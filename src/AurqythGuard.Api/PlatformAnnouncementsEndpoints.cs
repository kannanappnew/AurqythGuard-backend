using System.Security.Cryptography;
using System.Text.Json;
using AurqythGuard.Application.Abstractions;
using AurqythGuard.Domain.Organization;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Api;

public static class PlatformAnnouncementsEndpoints
{
    public static IEndpointRouteBuilder MapPlatformAnnouncementsEndpoints(this IEndpointRouteBuilder app)
    {
        var platform = app.MapGroup("/api/v1/platform/announcements").RequireAuthorization("platform-admin");
        platform.MapGet("/", ListPlatformAnnouncements);
        platform.MapPost("/", CreateAnnouncement);
        platform.MapPost("/{announcementId:guid}/publish", PublishAnnouncement);
        platform.MapPost("/{announcementId:guid}/archive", ArchiveAnnouncement);

        app.MapGet("/api/v1/announcements", ListTenantAnnouncements).RequireAuthorization();
        app.MapPost("/api/v1/announcements/{announcementId:guid}/acknowledge", AcknowledgeAnnouncement).RequireAuthorization();
        return app;
    }

    private static async Task<IResult> ListPlatformAnnouncements(
        PlatformDbContext db, string? status, Guid? targetTenantId, int? page, int? pageSize, CancellationToken ct)
    {
        var number = Math.Clamp(page ?? 1, 1, 100000);
        var size = Math.Clamp(pageSize ?? 50, 1, 100);
        var query = db.PlatformAnnouncements.AsNoTracking();
        if (!string.IsNullOrWhiteSpace(status))
        {
            if (!Enum.TryParse<PlatformAnnouncementStatus>(status, true, out var parsed))
                return Results.BadRequest(new { code = "invalid_status", message = "Status must be Draft, Published or Archived." });
            query = query.Where(x => x.Status == parsed);
        }
        if (targetTenantId is Guid tenantId) query = query.Where(x => x.TargetTenantId == tenantId);
        var total = await query.CountAsync(ct);
        var items = await query
            .OrderByDescending(x => x.CreatedAt).ThenByDescending(x => x.Id)
            .Skip((number - 1) * size).Take(size)
            .Select(x => new
            {
                x.Id, x.TargetTenantId, x.Title, x.Body,
                severity = x.Severity.ToString(), status = x.Status.ToString(),
                x.CreatedByEntraObjectId, x.CreatedAt, x.PublishedAt, x.ExpiresAt
            }).ToListAsync(ct);
        return Results.Ok(new { page = number, pageSize = size, total, items });
    }

    private static async Task<IResult> CreateAnnouncement(
        CreatePlatformAnnouncementRequest request, PlatformDbContext db, HttpContext http, CancellationToken ct)
    {
        if (!Enum.TryParse<PlatformAnnouncementSeverity>(request.Severity, true, out var severity))
            return Results.BadRequest(new { code = "invalid_severity", message = "Severity must be Info, Warning or Critical." });
        if (request.TargetTenantId is Guid tenantId && !await db.Tenants.AsNoTracking().AnyAsync(x => x.Id == tenantId, ct))
            return Results.NotFound(new { code = "target_tenant_not_found" });
        var oid = http.User.FindFirst("oid")?.Value;
        var tid = http.User.FindFirst("tid")?.Value;
        if (string.IsNullOrWhiteSpace(oid) || string.IsNullOrWhiteSpace(tid)) return Results.Forbid();

        PlatformAnnouncement announcement;
        try
        {
            announcement = new PlatformAnnouncement(request.TargetTenantId, request.Title, request.Body,
                severity, oid, request.ExpiresAt);
        }
        catch (ArgumentException ex)
        {
            return Results.BadRequest(new { code = "invalid_announcement", message = ex.Message });
        }

        db.PlatformAnnouncements.Add(announcement);
        db.PlatformAuditEntries.Add(new PlatformAuditEntry(tid, oid, "platform_announcement.created",
            "platform_announcement", announcement.Id.ToString(),
            JsonSerializer.Serialize(new { announcement.Title, announcement.TargetTenantId, severity = severity.ToString() }),
            http.TraceIdentifier));
        await db.SaveChangesAsync(ct);
        return Results.Created($"/api/v1/platform/announcements/{announcement.Id}",
            new { announcement.Id, announcement.Title, announcement.Body, severity = announcement.Severity.ToString(), status = announcement.Status.ToString(), announcement.TargetTenantId, announcement.CreatedAt, announcement.ExpiresAt });
    }

    private static async Task<IResult> PublishAnnouncement(
        Guid announcementId, PlatformDbContext db, HttpContext http, CancellationToken ct)
    {
        var announcement = await db.PlatformAnnouncements.FirstOrDefaultAsync(x => x.Id == announcementId, ct);
        if (announcement is null) return Results.NotFound();
        try { announcement.Publish(DateTimeOffset.UtcNow); }
        catch (InvalidOperationException ex) { return Results.Conflict(new { code = "announcement_cannot_be_published", message = ex.Message }); }
        var oid = http.User.FindFirst("oid")?.Value ?? "";
        var tid = http.User.FindFirst("tid")?.Value ?? "";
        db.PlatformAuditEntries.Add(new PlatformAuditEntry(tid, oid, "platform_announcement.published",
            "platform_announcement", announcement.Id.ToString(),
            JsonSerializer.Serialize(new { announcement.Title, announcement.TargetTenantId }), http.TraceIdentifier));
        await db.SaveChangesAsync(ct);
        return Results.Ok(new { announcement.Id, status = announcement.Status.ToString(), announcement.PublishedAt });
    }

    private static async Task<IResult> ArchiveAnnouncement(
        Guid announcementId, PlatformDbContext db, HttpContext http, CancellationToken ct)
    {
        var announcement = await db.PlatformAnnouncements.FirstOrDefaultAsync(x => x.Id == announcementId, ct);
        if (announcement is null) return Results.NotFound();
        announcement.Archive();
        db.PlatformAuditEntries.Add(new PlatformAuditEntry(
            http.User.FindFirst("tid")?.Value ?? "",
            http.User.FindFirst("oid")?.Value ?? "",
            "platform_announcement.archived", "platform_announcement", announcement.Id.ToString(), "{}",
            http.TraceIdentifier));
        await db.SaveChangesAsync(ct);
        return Results.Ok(new { announcement.Id, status = announcement.Status.ToString() });
    }

    private static async Task<IResult> ListTenantAnnouncements(
        AppDbContext db, ICurrentActor actor, CancellationToken ct)
    {
        if (actor.TenantId is null || actor.UserId is null) return Results.Forbid();
        var tenantId = actor.TenantId.Value;
        var userId = actor.UserId.Value;
        var now = DateTimeOffset.UtcNow;
        var items = await db.PlatformAnnouncements.AsNoTracking()
            .Where(x => x.Status == PlatformAnnouncementStatus.Published &&
                x.PublishedAt != null && x.PublishedAt <= now &&
                (x.ExpiresAt == null || x.ExpiresAt > now) &&
                (x.TargetTenantId == null || x.TargetTenantId == tenantId))
            .OrderByDescending(x => x.PublishedAt).ThenByDescending(x => x.Id)
            .Select(x => new
            {
                x.Id, x.Title, x.Body, severity = x.Severity.ToString(),
                x.PublishedAt, x.ExpiresAt,
                acknowledged = db.PlatformAnnouncementAcknowledgements.Any(a =>
                    a.AnnouncementId == x.Id && a.TenantId == tenantId && a.UserId == userId)
            }).ToListAsync(ct);
        return Results.Ok(new { items });
    }

    private static async Task<IResult> AcknowledgeAnnouncement(
        Guid announcementId, AppDbContext db, ICurrentActor actor, CancellationToken ct)
    {
        if (actor.TenantId is null || actor.UserId is null) return Results.Forbid();
        var tenantId = actor.TenantId.Value;
        var userId = actor.UserId.Value;
        var now = DateTimeOffset.UtcNow;

        if (await db.PlatformAnnouncementAcknowledgements.AnyAsync(
            x => x.AnnouncementId == announcementId && x.TenantId == tenantId && x.UserId == userId, ct))
            return Results.Ok(new { announcementId, acknowledged = true, replayed = true });

        var announcementExists = await db.PlatformAnnouncements.AnyAsync(x =>
            x.Id == announcementId &&
            x.Status == PlatformAnnouncementStatus.Published &&
            x.PublishedAt != null && x.PublishedAt <= now &&
            (x.ExpiresAt == null || x.ExpiresAt > now) &&
            (x.TargetTenantId == null || x.TargetTenantId == tenantId), ct);
        if (!announcementExists) return Results.NotFound();

        db.PlatformAnnouncementAcknowledgements.Add(
            new PlatformAnnouncementAcknowledgement(announcementId, tenantId, userId, now));
        try { await db.SaveChangesAsync(ct); }
        catch (DbUpdateException)
        {
            db.ChangeTracker.Clear();
            var replayed = await db.PlatformAnnouncementAcknowledgements.AnyAsync(
                x => x.AnnouncementId == announcementId && x.TenantId == tenantId && x.UserId == userId, ct);
            if (!replayed) throw;
            return Results.Ok(new { announcementId, acknowledged = true, replayed = true });
        }
        return Results.Ok(new { announcementId, acknowledged = true, replayed = false });
    }
}

public sealed record CreatePlatformAnnouncementRequest(
    Guid? TargetTenantId, string Title, string Body, string Severity, DateTimeOffset? ExpiresAt);
