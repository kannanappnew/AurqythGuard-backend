using System.Security.Cryptography;
using System.Text;
using AurqythGuard.Api.Api;
using AurqythGuard.Application.Abstractions;
using AurqythGuard.Domain.Compliance;
using AurqythGuard.Infrastructure.Persistence;
using AurqythGuard.Infrastructure.Storage;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Api;

public static class ComplianceEndpoints
{
    private const long MaxEvidenceBytes = 25L * 1024 * 1024;
    private static readonly string[] SupportedTypes = ["application/pdf", "image/png", "image/jpeg"];

    public static IEndpointRouteBuilder MapComplianceEndpoints(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api/v1");
        api.MapGet("/compliance/controls", ListTenantControls).RequireAuthorization("permission:documents.read");
        api.MapGet("/compliance/branches", ListTenantBranches).RequireAuthorization("permission:documents.read");
        api.MapGet("/compliance/evidence", ListTenantEvidence).RequireAuthorization("permission:documents.read");
        api.MapPost("/compliance/evidence", UploadEvidence)
            .RequireAuthorization("permission:documents.manage").DisableAntiforgery();
        api.MapGet("/compliance/evidence/{evidenceId:guid}/download", DownloadTenantEvidence)
            .RequireAuthorization("permission:documents.read");

        var platform = app.MapGroup("/api/v1/platform/compliance").RequireAuthorization("platform-admin");
        platform.MapGet("/controls", ListPlatformControls);
        platform.MapPost("/controls", CreateControl);
        platform.MapPost("/controls/{controlId:guid}/deactivate", DeactivateControl);
        platform.MapGet("/evidence", ListPlatformEvidence);
        platform.MapPost("/evidence/{evidenceId:guid}/review", ReviewEvidence);
        platform.MapGet("/evidence/{evidenceId:guid}/download", DownloadPlatformEvidence);
        return app;
    }

    private static async Task<IResult> ListTenantBranches(
        AppDbContext db, ICurrentActor actor, HttpContext http, CancellationToken ct)
    {
        if (actor.TenantId is null) return Results.Forbid();
        var scope = await BranchAccessResolver.ResolveAsync(db, actor, http, actor.TenantId.Value, null, ct);
        if (!scope.Allowed) return Results.NotFound();

        var query = db.Branches.AsNoTracking()
            .Where(x => x.TenantId == actor.TenantId && x.IsActive);
        if (scope.AllowedBranchIds is not null)
            query = query.Where(x => scope.AllowedBranchIds.Contains(x.Id));
        var items = await query.OrderBy(x => x.Name)
            .Select(x => new { id = x.Id, name = x.Name, code = x.Code })
            .ToListAsync(ct);
        return Results.Ok(new { items });
    }

    private static async Task<IResult> ListTenantControls(AppDbContext db, CancellationToken ct)
    {
        var items = await db.ComplianceControls.AsNoTracking().Where(x => x.IsActive)
            .OrderBy(x => x.Framework).ThenBy(x => x.Code)
            .Select(x => new { x.Id, x.Code, x.Framework, x.Title, x.Description, x.Owner, x.IsActive })
            .ToListAsync(ct);
        return Results.Ok(new { items });
    }

    private static async Task<IResult> ListTenantEvidence(
        AppDbContext db, ICurrentActor actor, HttpContext http, Guid? branchId,
        string? status, int? page, int? pageSize, CancellationToken ct)
    {
        if (actor.TenantId is null) return Results.Forbid();
        var scope = await BranchAccessResolver.ResolveAsync(db, actor, http, actor.TenantId.Value, branchId, ct);
        if (!scope.Allowed) return Results.NotFound();
        var number = Math.Clamp(page ?? 1, 1, 100000);
        var size = Math.Clamp(pageSize ?? 50, 1, 100);
        var query = db.ComplianceEvidence.AsNoTracking().Where(x => x.TenantId == actor.TenantId);
        if (scope.AllowedBranchIds is not null)
            query = query.Where(x => x.BranchId != null && scope.AllowedBranchIds.Contains(x.BranchId.Value));
        if (branchId is not null) query = query.Where(x => x.BranchId == branchId);
        if (!string.IsNullOrWhiteSpace(status)) query = query.Where(x => x.Status == status.Trim());
        var total = await query.CountAsync(ct);
        var items = await (from evidence in query
                           join control in db.ComplianceControls.AsNoTracking() on evidence.ControlId equals control.Id
                           orderby evidence.CreatedAt descending
                           select new
                           {
                               evidence.Id, evidence.ControlId, control.Code, control.Title, evidence.BranchId,
                               evidence.FileName, evidence.ContentType, evidence.SizeBytes, evidence.Sha256,
                               evidence.Description, evidence.Status, evidence.ReviewedAt,
                               evidence.ReviewNote, evidence.CreatedAt
                           })
            .Skip((number - 1) * size).Take(size).ToListAsync(ct);
        return Results.Ok(new { page = number, pageSize = size, total, items });
    }

    private static async Task<IResult> UploadEvidence(
        [FromForm(Name = "file")] IFormFile? file,
        [FromForm(Name = "controlId")] Guid controlId,
        [FromForm(Name = "branchId")] Guid? branchId,
        [FromForm(Name = "description")] string? description,
        AppDbContext db, ICurrentActor actor, HttpContext http,
        IEmployeeDocumentStorage storage, AuditWriter audit, CancellationToken ct)
    {
        if (actor.TenantId is null || actor.UserId is null) return Results.Forbid();
        if (file is null || file.Length is <= 0 or > MaxEvidenceBytes)
            return Results.BadRequest(new ApiError("invalid_compliance_evidence_size", "A non-empty evidence file up to 25 MB is required.", http.TraceIdentifier));
        if (description?.Trim().Length is > 2000)
            return Results.BadRequest(new ApiError("invalid_compliance_evidence_description", "Evidence description must not exceed 2000 characters.", http.TraceIdentifier));
        var control = await db.ComplianceControls.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == controlId && x.IsActive, ct);
        if (control is null) return Results.NotFound();

        var scope = await BranchAccessResolver.ResolveAsync(db, actor, http, actor.TenantId.Value, branchId, ct);
        if (!scope.Allowed) return Results.NotFound();
        if (branchId is null && scope.AllowedBranchIds is not null)
            return Results.BadRequest(new ApiError("compliance_branch_required", "Choose a branch within your access scope.", http.TraceIdentifier));
        if (branchId is not null &&
            !await db.Branches.AsNoTracking().AnyAsync(x => x.Id == branchId && x.TenantId == actor.TenantId && x.IsActive, ct))
            return Results.NotFound();

        var fileName = Path.GetFileName(file.FileName ?? string.Empty).Trim();
        var contentType = (file.ContentType ?? string.Empty).ToLowerInvariant();
        if (fileName.Length is 0 or > 240)
            return Results.BadRequest(new ApiError("invalid_compliance_file_name", "File name must be between 1 and 240 characters.", http.TraceIdentifier));
        if (!SupportedTypes.Contains(contentType, StringComparer.Ordinal))
            return Results.BadRequest(new ApiError("unsupported_compliance_file_type", "Only PDF, PNG and JPEG evidence is supported.", http.TraceIdentifier));

        await using var input = new MemoryStream(checked((int)file.Length));
        await file.CopyToAsync(input, ct);
        if (input.Length != file.Length)
            return Results.BadRequest(new ApiError("invalid_compliance_file_size", "Uploaded file length could not be verified.", http.TraceIdentifier));
        input.Position = 0;
        var header = new byte[8];
        var read = await input.ReadAsync(header.AsMemory(), ct);
        if (!HasValidSignature(contentType, header, read))
            return Results.BadRequest(new ApiError("invalid_compliance_file_signature", "File content does not match its declared media type.", http.TraceIdentifier));
        var digest = Convert.ToHexString(SHA256.HashData(input.ToArray()));
        input.Position = 0;

        string? storageKey = null;
        var persisted = false;
        try
        {
            storageKey = await storage.SaveAsync(input, file.Length, ct);
            var evidence = new ComplianceEvidence(actor.TenantId.Value, controlId, branchId, actor.UserId.Value,
                fileName, contentType, file.Length, digest, storageKey,
                string.IsNullOrWhiteSpace(description) ? $"Evidence submitted for {control.Code}." : description.Trim());
            db.ComplianceEvidence.Add(evidence);
            await db.SaveChangesAsync(ct);
            persisted = true;
            await audit.WriteAsync(actor.TenantId.Value, actor.UserId, "compliance.evidence.submitted",
                "compliance_evidence", evidence.Id.ToString(), http.TraceIdentifier, ct);
            return Results.Created($"/api/v1/compliance/evidence/{evidence.Id}/download",
                new { evidence.Id, evidence.ControlId, control.Code, evidence.BranchId, evidence.FileName,
                    evidence.ContentType, evidence.SizeBytes, evidence.Sha256, evidence.Status, evidence.CreatedAt });
        }
        catch
        {
            if (!persisted && !string.IsNullOrWhiteSpace(storageKey))
            {
                try { await storage.DeleteAsync(storageKey, CancellationToken.None); } catch { /* preserve original failure */ }
            }
            throw;
        }
    }

    private static async Task<IResult> DownloadTenantEvidence(
        Guid evidenceId, AppDbContext db, ICurrentActor actor, HttpContext http,
        IEmployeeDocumentStorage storage, AuditWriter audit, CancellationToken ct)
    {
        if (actor.TenantId is null) return Results.Forbid();
        var evidence = await db.ComplianceEvidence.AsNoTracking()
            .FirstOrDefaultAsync(x => x.Id == evidenceId && x.TenantId == actor.TenantId, ct);
        if (evidence is null) return Results.NotFound();
        if (evidence.BranchId is Guid branchId)
        {
            var scope = await BranchAccessResolver.ResolveAsync(db, actor, http, evidence.TenantId, branchId, ct);
            if (!scope.Allowed || !http.User.HasClaim("permission", "documents.read")) return Results.NotFound();
        }
        else
        {
            // Tenant-wide evidence is visible only to users with tenant-wide branch access.
            var tenantWideScope = await BranchAccessResolver.ResolveAsync(
                db, actor, http, evidence.TenantId, null, ct);
            if (!tenantWideScope.Allowed || tenantWideScope.AllowedBranchIds is not null)
                return Results.NotFound();
        }

        var bytes = await ReadAndVerifyAsync(storage, evidence.StorageKey, evidence.SizeBytes, evidence.Sha256, ct);
        if (bytes is null) return Results.Conflict(new ApiError("compliance_evidence_integrity_failed", "Evidence content did not match its recorded digest.", http.TraceIdentifier));
        await audit.WriteAsync(evidence.TenantId, actor.UserId, "compliance.evidence.downloaded",
            "compliance_evidence", evidence.Id.ToString(), http.TraceIdentifier, ct);
        SetPrivateDownloadHeaders(http);
        return Results.File(bytes, evidence.ContentType, evidence.FileName, enableRangeProcessing: false);
    }

    private static async Task<IResult> ListPlatformControls(PlatformDbContext db, CancellationToken ct)
    {
        var items = await db.ComplianceControls.AsNoTracking().OrderBy(x => x.Framework).ThenBy(x => x.Code)
            .Select(x => new { x.Id, x.Code, x.Framework, x.Title, x.Description, x.Owner, x.IsActive, x.CreatedAt })
            .ToListAsync(ct);
        return Results.Ok(new { items });
    }

    private static async Task<IResult> CreateControl(
        CreateComplianceControlRequest request, PlatformDbContext db, PlatformSecurityEventWriter events,
        HttpContext http, CancellationToken ct)
    {
        ComplianceControl control;
        try { control = new ComplianceControl(request.Code, request.Framework, request.Title, request.Description, request.Owner); }
        catch (ArgumentException ex) { return Results.BadRequest(new ApiError("invalid_compliance_control", ex.Message, http.TraceIdentifier)); }
        var duplicate = await db.ComplianceControls.AnyAsync(x => x.Code == control.Code, ct);
        if (duplicate) return Results.Conflict(new ApiError("compliance_control_exists", "A control with this code already exists.", http.TraceIdentifier));
        db.ComplianceControls.Add(control);
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException) { return Results.Conflict(new ApiError("compliance_control_conflict", "The control code already exists.", http.TraceIdentifier)); }
        var actor = http.User.FindFirst("oid")?.Value;
        await events.WriteAsync("compliance_control_created", "Success", "Info", "platform", null, null,
            http.User.FindFirst("tid")?.Value, actor, http.TraceIdentifier,
            System.Text.Json.JsonSerializer.Serialize(new { control.Code }), ct);
        return Results.Created($"/api/v1/platform/compliance/controls/{control.Id}",
            new { control.Id, control.Code, control.Framework, control.Title, control.Description, control.Owner, control.IsActive });
    }

    private static async Task<IResult> DeactivateControl(
        Guid controlId, PlatformDbContext db, PlatformSecurityEventWriter events, HttpContext http, CancellationToken ct)
    {
        var control = await db.ComplianceControls.FirstOrDefaultAsync(x => x.Id == controlId, ct);
        if (control is null) return Results.NotFound();
        control.Deactivate();
        await db.SaveChangesAsync(ct);
        await events.WriteAsync("compliance_control_deactivated", "Success", "Warning", "platform", null, null,
            http.User.FindFirst("tid")?.Value, http.User.FindFirst("oid")?.Value, http.TraceIdentifier,
            System.Text.Json.JsonSerializer.Serialize(new { control.Code }), ct);
        return Results.Ok(new { control.Id, control.Code, control.IsActive });
    }

    private static async Task<IResult> ListPlatformEvidence(
        PlatformDbContext db, Guid? tenantId, Guid? controlId, string? status,
        int? page, int? pageSize, CancellationToken ct)
    {
        var number = Math.Clamp(page ?? 1, 1, 100000);
        var size = Math.Clamp(pageSize ?? 50, 1, 100);
        var query = from evidence in db.ComplianceEvidence.AsNoTracking()
                    join tenant in db.Tenants.AsNoTracking() on evidence.TenantId equals tenant.Id
                    join control in db.ComplianceControls.AsNoTracking() on evidence.ControlId equals control.Id
                    select new { evidence, tenant, control };
        if (tenantId is not null) query = query.Where(x => x.evidence.TenantId == tenantId);
        if (controlId is not null) query = query.Where(x => x.evidence.ControlId == controlId);
        if (!string.IsNullOrWhiteSpace(status)) query = query.Where(x => x.evidence.Status == status.Trim());
        var total = await query.CountAsync(ct);
        var items = await query.OrderByDescending(x => x.evidence.CreatedAt).Skip((number - 1) * size).Take(size)
            .Select(x => new { x.evidence.Id, x.evidence.TenantId, tenantName = x.tenant.Name,
                x.control.Code, controlTitle = x.control.Title, x.evidence.BranchId, x.evidence.FileName,
                x.evidence.ContentType, x.evidence.SizeBytes, x.evidence.Sha256, x.evidence.Description,
                x.evidence.Status, x.evidence.ReviewedByEntraObjectId, x.evidence.ReviewedAt,
                x.evidence.ReviewNote, x.evidence.CreatedAt })
            .ToListAsync(ct);
        return Results.Ok(new { page = number, pageSize = size, total, items });
    }

    private static async Task<IResult> ReviewEvidence(
        Guid evidenceId, ReviewComplianceEvidenceRequest request, PlatformDbContext db,
        PlatformSecurityEventWriter events, HttpContext http, CancellationToken ct)
    {
        var evidence = await db.ComplianceEvidence.FirstOrDefaultAsync(x => x.Id == evidenceId, ct);
        if (evidence is null) return Results.NotFound();
        try { evidence.Review(request.Decision, http.User.FindFirst("oid")?.Value ?? "", request.Note); }
        catch (ArgumentException ex) { return Results.BadRequest(new ApiError("invalid_compliance_review", ex.Message, http.TraceIdentifier)); }
        catch (InvalidOperationException ex) { return Results.Conflict(new ApiError("compliance_evidence_already_reviewed", ex.Message, http.TraceIdentifier)); }
        await db.SaveChangesAsync(ct);
        await events.WriteAsync("compliance_evidence_reviewed", "Success", "Info", "platform", evidence.TenantId, null,
            http.User.FindFirst("tid")?.Value, http.User.FindFirst("oid")?.Value, http.TraceIdentifier,
            System.Text.Json.JsonSerializer.Serialize(new { evidenceId, evidence.Status }), ct);
        return Results.Ok(new { evidence.Id, evidence.Status, evidence.ReviewedAt, evidence.ReviewNote });
    }

    private static async Task<IResult> DownloadPlatformEvidence(
        Guid evidenceId, PlatformDbContext db, IEmployeeDocumentStorage storage,
        HttpContext http, CancellationToken ct)
    {
        var evidence = await db.ComplianceEvidence.AsNoTracking().FirstOrDefaultAsync(x => x.Id == evidenceId, ct);
        if (evidence is null) return Results.NotFound();
        var bytes = await ReadAndVerifyAsync(storage, evidence.StorageKey, evidence.SizeBytes, evidence.Sha256, ct);
        if (bytes is null) return Results.Conflict(new ApiError("compliance_evidence_integrity_failed", "Evidence content did not match its recorded digest.", http.TraceIdentifier));
        SetPrivateDownloadHeaders(http);
        return Results.File(bytes, evidence.ContentType, evidence.FileName, enableRangeProcessing: false);
    }

    private static async Task<byte[]?> ReadAndVerifyAsync(
        IEmployeeDocumentStorage storage, string storageKey, long sizeBytes, string sha256, CancellationToken ct)
    {
        await using var stream = await storage.OpenReadAsync(storageKey, ct);
        if (stream is null) return null;
        await using var buffer = new MemoryStream(checked((int)sizeBytes));
        await stream.CopyToAsync(buffer, ct);
        if (buffer.Length != sizeBytes) return null;
        var actual = SHA256.HashData(buffer.GetBuffer().AsSpan(0, checked((int)buffer.Length)));
        var expected = Convert.FromHexString(sha256);
        if (!CryptographicOperations.FixedTimeEquals(actual, expected)) return null;
        return buffer.ToArray();
    }

    private static bool HasValidSignature(string contentType, byte[] bytes, int length) =>
        contentType switch
        {
            "application/pdf" => length >= 5 && bytes[0] == 0x25 && bytes[1] == 0x50 && bytes[2] == 0x44 && bytes[3] == 0x46 && bytes[4] == 0x2D,
            "image/png" => length >= 8 && bytes.AsSpan(0, 8).SequenceEqual(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A }),
            "image/jpeg" => length >= 3 && bytes[0] == 0xFF && bytes[1] == 0xD8 && bytes[2] == 0xFF,
            _ => false
        };

    private static void SetPrivateDownloadHeaders(HttpContext http)
    {
        http.Response.Headers.CacheControl = "private, no-store";
        http.Response.Headers["X-Content-Type-Options"] = "nosniff";
    }
}

public sealed record CreateComplianceControlRequest(string Code, string Framework, string Title, string Description, string Owner);
public sealed record ReviewComplianceEvidenceRequest(string Decision, string Note);
