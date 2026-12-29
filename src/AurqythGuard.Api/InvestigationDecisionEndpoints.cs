using AurqythGuard.Api.Api;
using AurqythGuard.Application.Abstractions;
using AurqythGuard.Domain.Support;
using AurqythGuard.Infrastructure.Persistence;
using AurqythGuard.Infrastructure.Storage;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Api;

public static class InvestigationDecisionEndpoints
{
    public static IEndpointRouteBuilder MapInvestigationDecisionEndpoints(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/v1");
        api.MapGet("/support/investigation-decisions/pending", ListPendingHrReviews)
            .RequireAuthorization("permission:investigation.decisions.review");
        api.MapGet("/support/investigation-decisions/{decisionId:guid}/evidence/{entryId:guid}", DownloadPendingDecisionEvidence)
            .RequireAuthorization("permission:investigation.decisions.review");
        api.MapGet("/support/investigations/{investigationId:guid}/decisions", ListDecisions)
            .RequireAuthorization("permission:support.investigate");
        api.MapPost("/support/investigations/{investigationId:guid}/decisions", CreateDecision)
            .RequireAuthorization("permission:support.investigate");
        api.MapPost("/support/investigation-decisions/{decisionId:guid}/review", ReviewDecision)
            .RequireAuthorization("permission:investigation.decisions.review");
        return app;
    }

    private static async Task<IResult> ListPendingHrReviews(
        AppDbContext db, ICurrentActor actor, HttpContext http, int? page, int? pageSize, CancellationToken ct)
    {
        if (actor.TenantId is not Guid tenantId || actor.UserId is not Guid reviewerUserId)
            return Results.Forbid();

        var scope = await BranchAccessResolver.ResolveAsync(db, actor, http, tenantId, null, ct);
        if (!scope.Allowed) return Results.NotFound();

        var number = Math.Clamp(page ?? 1, 1, 100000);
        var size = Math.Clamp(pageSize ?? 50, 1, 100);
        var query =
            from decision in db.InvestigationDecisions.AsNoTracking()
            join investigation in db.SupportInvestigations.AsNoTracking()
                on new { decision.TenantId, decision.InvestigationId }
                equals new { investigation.TenantId, InvestigationId = investigation.Id }
            join employee in db.Employees.AsNoTracking()
                on new { decision.TenantId, decision.EmployeeId }
                equals new { employee.TenantId, EmployeeId = employee.Id }
            join finding in db.SupportInvestigationEntries.AsNoTracking()
                on new { decision.TenantId, decision.FindingEntryId }
                equals new { finding.TenantId, FindingEntryId = finding.Id }
            where decision.TenantId == tenantId
                && decision.RecommendedByUserId != reviewerUserId
                && !db.InvestigationDecisionReviews.AsNoTracking()
                    .Any(review => review.TenantId == tenantId && review.InvestigationDecisionId == decision.Id)
            select new
            {
                decision.Id,
                InvestigationId = investigation.Id,
                investigation.Title,
                investigation.BranchId,
                EmployeeId = employee.Id,
                EmployeeName = employee.FirstName + " " + employee.LastName,
                decision.FindingEntryId,
                FindingBody = finding.Body,
                decision.Recommendation,
                decision.Rationale,
                decision.RecommendedByUserId,
                decision.CreatedAt
            };

        if (scope.AllowedBranchIds is not null)
            query = query.Where(x => scope.AllowedBranchIds.Contains(x.BranchId));

        var total = await query.CountAsync(ct);
        var items = await query.OrderByDescending(x => x.CreatedAt)
            .ThenBy(x => x.Id)
            .Skip((number - 1) * size).Take(size)
            .Select(x => new
            {
                x.Id, x.InvestigationId, x.Title, x.BranchId, x.EmployeeId, x.EmployeeName,
                x.FindingEntryId, x.FindingBody, x.Recommendation, x.Rationale,
                x.RecommendedByUserId, x.CreatedAt
            }).ToListAsync(ct);

        var investigationIds = items.Select(x => x.InvestigationId).Distinct().ToArray();
        var evidence = await db.InvestigationEvidenceRecords.AsNoTracking()
            .Where(x => x.TenantId == tenantId && investigationIds.Contains(x.InvestigationId))
            .OrderByDescending(x => x.CreatedAt)
            .Select(x => new
            {
                x.InvestigationId, x.EntryId, x.FileName, x.ContentType, x.SizeBytes, x.Sha256,
                IntegrityStatus = db.InvestigationEvidenceCustody.Any(custody =>
                    custody.TenantId == tenantId && custody.EntryId == x.EntryId && custody.EventType == "IntegrityMismatch")
                    ? "IntegrityMismatch" : x.IntegrityStatus,
                x.CreatedAt
            })
            .ToListAsync(ct);
        var enriched = items.Select(item => new
        {
            item.Id, item.InvestigationId, item.Title, item.BranchId, item.EmployeeId, item.EmployeeName,
            item.FindingEntryId, item.FindingBody, item.Recommendation, item.Rationale,
            item.RecommendedByUserId, item.CreatedAt,
            evidence = evidence.Where(record => record.InvestigationId == item.InvestigationId).ToArray()
        }).ToList();

        return Results.Ok(new { page = number, pageSize = size, total, items = enriched });
    }

    private static async Task<IResult> DownloadPendingDecisionEvidence(
        Guid decisionId, Guid entryId, AppDbContext db, ICurrentActor actor, HttpContext http,
        IEmployeeDocumentStorage storage, AuditWriter audit, CancellationToken ct)
    {
        if (actor.TenantId is not Guid tenantId || actor.UserId is not Guid reviewerUserId)
            return Results.Forbid();

        var decision = await db.InvestigationDecisions.AsNoTracking().FirstOrDefaultAsync(x =>
            x.Id == decisionId && x.TenantId == tenantId && x.RecommendedByUserId != reviewerUserId &&
            !db.InvestigationDecisionReviews.Any(review => review.TenantId == tenantId &&
                review.InvestigationDecisionId == x.Id), ct);
        if (decision is null) return Results.NotFound();

        var scope = await BranchAccessResolver.ResolveAsync(db, actor, http, tenantId, decision.BranchId, ct);
        if (!scope.Allowed) return Results.NotFound();

        var record = await db.InvestigationEvidenceRecords.FirstOrDefaultAsync(x =>
            x.TenantId == tenantId && x.InvestigationId == decision.InvestigationId && x.EntryId == entryId, ct);
        if (record is null) return Results.NotFound();

        await using var stream = await storage.OpenReadAsync(record.StorageKey, ct);
        if (stream is null) return Results.NotFound();
        await using var buffer = new MemoryStream();
        await stream.CopyToAsync(buffer, ct);
        var bytes = buffer.ToArray();
        var eventType = string.IsNullOrWhiteSpace(record.Sha256) ? "LegacyUnverifiedDownload" : "Downloaded";
        if (!string.IsNullOrWhiteSpace(record.Sha256))
        {
            var actual = System.Security.Cryptography.SHA256.HashData(bytes);
            var expected = Convert.FromHexString(record.Sha256);
            if (record.SizeBytes != bytes.LongLength ||
                !System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(actual, expected))
            {
                db.InvestigationEvidenceCustody.Add(new InvestigationEvidenceCustody(
                    tenantId, decision.InvestigationId, entryId, reviewerUserId, "IntegrityMismatch", http.TraceIdentifier));
                await db.SaveChangesAsync(ct);
                await audit.WriteAsync(tenantId, reviewerUserId, "support.investigation.hr_evidence_integrity_mismatch",
                    "support_investigation_entry", entryId.ToString(), http.TraceIdentifier, ct);
                return Results.Conflict(new ApiError("evidence_integrity_mismatch",
                    "The evidence file does not match its recorded SHA-256 digest. Download was blocked.", http.TraceIdentifier));
            }
        }

        db.InvestigationEvidenceCustody.Add(new InvestigationEvidenceCustody(
            tenantId, decision.InvestigationId, entryId, reviewerUserId, eventType, http.TraceIdentifier));
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(tenantId, reviewerUserId, "support.investigation.hr_evidence_downloaded",
            "support_investigation_entry", entryId.ToString(), http.TraceIdentifier, ct);
        http.Response.Headers.CacheControl = "private, no-store";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
        return Results.File(bytes, record.ContentType, record.FileName, enableRangeProcessing: false);
    }

    private static async Task<IResult> ListDecisions(
        Guid investigationId, AppDbContext db, ICurrentActor actor, HttpContext http, CancellationToken ct)
    {
        if (actor.TenantId is null) return Results.Forbid();
        var investigation = await db.SupportInvestigations.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == investigationId && x.TenantId == actor.TenantId, ct);
        if (investigation is null) return Results.NotFound();
        if (!(await BranchAccessResolver.ResolveAsync(db, actor, http, investigation.TenantId, investigation.BranchId, ct)).Allowed)
            return Results.NotFound();

        var items = await db.InvestigationDecisions.AsNoTracking()
            .Where(x => x.TenantId == actor.TenantId && x.InvestigationId == investigationId)
            .OrderByDescending(x => x.CreatedAt)
            .Select(x => new
            {
                x.Id, x.FindingEntryId, x.EmployeeId, x.Recommendation, x.Rationale,
                x.RecommendedByUserId, x.CreatedAt,
                review = db.InvestigationDecisionReviews.AsNoTracking()
                    .Where(review => review.InvestigationDecisionId == x.Id)
                    .Select(review => new { review.Id, review.Decision, review.Note, review.ReviewerUserId, review.ReviewedAt })
                    .FirstOrDefault()
            }).ToListAsync(ct);
        return Results.Ok(new { items });
    }

    private static async Task<IResult> CreateDecision(
        Guid investigationId, CreateInvestigationDecisionRequest request,
        AppDbContext db, ICurrentActor actor, HttpContext http, AuditWriter audit, CancellationToken ct)
    {
        if (actor.TenantId is null || actor.UserId is null) return Results.Forbid();
        var investigation = await db.SupportInvestigations.FirstOrDefaultAsync(
            x => x.Id == investigationId && x.TenantId == actor.TenantId, ct);
        if (investigation is null) return Results.NotFound();
        if (investigation.Status == "Closed")
            return Results.Conflict(new ApiError("investigation_closed", "Reopen the case before recording a new decision recommendation.", http.TraceIdentifier));
        if (!(await BranchAccessResolver.ResolveAsync(db, actor, http, investigation.TenantId, investigation.BranchId, ct)).Allowed)
            return Results.NotFound();

        var employee = await db.Employees.AsNoTracking().AnyAsync(x =>
            x.Id == request.EmployeeId && x.TenantId == actor.TenantId && x.BranchId == investigation.BranchId, ct);
        if (!employee) return Results.NotFound();
        var finding = await db.SupportInvestigationEntries.AsNoTracking().FirstOrDefaultAsync(x =>
            x.Id == request.FindingEntryId && x.TenantId == actor.TenantId &&
            x.InvestigationId == investigationId && x.EntryType == "Finding" &&
            x.SubjectEmployeeId == request.EmployeeId, ct);
        if (finding is null)
            return Results.BadRequest(new ApiError("subject_linked_finding_required",
                "A decision must reference a finding explicitly linked to the same employee.", http.TraceIdentifier));

        InvestigationDecision decision;
        try
        {
            decision = new InvestigationDecision(investigation.TenantId, investigation.Id, investigation.BranchId,
                finding.Id, request.EmployeeId, actor.UserId.Value, request.Recommendation, request.Rationale);
        }
        catch (ArgumentException ex)
        {
            return Results.BadRequest(new ApiError("invalid_investigation_decision", ex.Message, http.TraceIdentifier));
        }

        db.InvestigationDecisions.Add(decision);
        await db.SaveChangesAsync(ct);
        await audit.WriteAsync(decision.TenantId, actor.UserId, "support.investigation.decision_recommended",
            "investigation_decision", decision.Id.ToString(), http.TraceIdentifier, ct);
        return Results.Created($"/api/v1/support/investigations/{investigation.Id}/decisions",
            new { decision.Id, decision.FindingEntryId, decision.EmployeeId, decision.Recommendation,
                decision.Rationale, decision.RecommendedByUserId, decision.CreatedAt, review = (object?)null });
    }

    private static async Task<IResult> ReviewDecision(
        Guid decisionId, ReviewInvestigationDecisionRequest request,
        AppDbContext db, ICurrentActor actor, HttpContext http, AuditWriter audit, CancellationToken ct)
    {
        if (actor.TenantId is null || actor.UserId is null) return Results.Forbid();
        var decision = await db.InvestigationDecisions.FirstOrDefaultAsync(
            x => x.Id == decisionId && x.TenantId == actor.TenantId, ct);
        if (decision is null) return Results.NotFound();
        if (decision.RecommendedByUserId == actor.UserId)
            return Results.Conflict(new ApiError("independent_review_required",
                "The reviewer must be a different authorized HR user from the person who submitted the recommendation.", http.TraceIdentifier));
        if (!(await BranchAccessResolver.ResolveAsync(db, actor, http, decision.TenantId, decision.BranchId, ct)).Allowed)
            return Results.NotFound();
        if (await db.InvestigationDecisionReviews.AnyAsync(x => x.InvestigationDecisionId == decisionId && x.TenantId == actor.TenantId, ct))
            return Results.Conflict(new ApiError("investigation_decision_already_reviewed", "This recommendation already has an immutable HR review.", http.TraceIdentifier));

        InvestigationDecisionReview review;
        try { review = new InvestigationDecisionReview(decision.TenantId, decision.Id, actor.UserId.Value, request.Decision, request.Note); }
        catch (ArgumentException ex) { return Results.BadRequest(new ApiError("invalid_investigation_decision_review", ex.Message, http.TraceIdentifier)); }

        db.InvestigationDecisionReviews.Add(review);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            return Results.Conflict(new ApiError("investigation_decision_review_race", "Another HR reviewer has already recorded the decision. Refresh the case.", http.TraceIdentifier));
        }
        await audit.WriteAsync(decision.TenantId, actor.UserId, "support.investigation.decision_reviewed",
            "investigation_decision", decision.Id.ToString(), http.TraceIdentifier, ct);
        return Results.Ok(new { review.Id, decisionId = review.InvestigationDecisionId, review.Decision, review.Note, review.ReviewerUserId, review.ReviewedAt });
    }
}

public sealed record CreateInvestigationDecisionRequest(Guid FindingEntryId, Guid EmployeeId, string Recommendation, string Rationale);
public sealed record ReviewInvestigationDecisionRequest(string Decision, string Note);
