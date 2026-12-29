using AurqythGuard.Api.Api;
using AurqythGuard.Application.Abstractions;
using AurqythGuard.Domain.Support;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Api;

public static class InvestigationDecisionEndpoints
{
    public static IEndpointRouteBuilder MapInvestigationDecisionEndpoints(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/v1");
        api.MapGet("/support/investigations/{investigationId:guid}/decisions", ListDecisions)
            .RequireAuthorization("permission:support.investigate");
        api.MapPost("/support/investigations/{investigationId:guid}/decisions", CreateDecision)
            .RequireAuthorization("permission:support.investigate");
        api.MapPost("/support/investigation-decisions/{decisionId:guid}/review", ReviewDecision)
            .RequireAuthorization("permission:support.investigate", "permission:hr.manage");
        return app;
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
