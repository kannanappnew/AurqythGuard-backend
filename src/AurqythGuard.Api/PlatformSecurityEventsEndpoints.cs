using AurqythGuard.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Api;

public static class PlatformSecurityEventsEndpoints
{
    public static IEndpointRouteBuilder MapPlatformSecurityEventsEndpoints(this IEndpointRouteBuilder app)
    {
        var platform = app.MapGroup("/api/v1/platform/security").RequireAuthorization("platform-admin");
        platform.MapGet("/events", ListEvents);
        platform.MapGet("/summary", Summary);
        return app;
    }

    private static (DateTimeOffset Start, DateTimeOffset End)? Range(
        DateTimeOffset? from, DateTimeOffset? to, out IResult? error)
    {
        var now = DateTimeOffset.UtcNow;
        var end = to ?? now;
        var start = from ?? end.AddDays(-30);
        if (start > end || end - start > TimeSpan.FromDays(90) || end > now.AddMinutes(5))
        {
            error = Results.BadRequest(new { code = "invalid_date_range",
                message = "Security event range must be ordered, no longer than 90 days and cannot be in the future." });
            return null;
        }
        error = null;
        return (start, end);
    }

    private static async Task<IResult> ListEvents(
        PlatformDbContext db,
        string? eventType,
        string? outcome,
        string? severity,
        string? source,
        Guid? tenantId,
        string? entraObjectId,
        DateTimeOffset? from,
        DateTimeOffset? to,
        int? page,
        int? pageSize,
        CancellationToken ct)
    {
        var range = Range(from, to, out var error);
        if (error is not null) return error;
        var number = Math.Clamp(page ?? 1, 1, 100000);
        var size = Math.Clamp(pageSize ?? 50, 1, 100);
        var query = db.PlatformSecurityEvents.AsNoTracking()
            .Where(x => x.CreatedAt >= range!.Value.Start && x.CreatedAt <= range.Value.End);
        if (!string.IsNullOrWhiteSpace(eventType)) query = query.Where(x => x.EventType == eventType.Trim());
        if (!string.IsNullOrWhiteSpace(outcome)) query = query.Where(x => x.Outcome == outcome.Trim());
        if (!string.IsNullOrWhiteSpace(severity)) query = query.Where(x => x.Severity == severity.Trim());
        if (!string.IsNullOrWhiteSpace(source)) query = query.Where(x => x.Source == source.Trim());
        if (tenantId is not null) query = query.Where(x => x.TenantId == tenantId);
        if (!string.IsNullOrWhiteSpace(entraObjectId)) query = query.Where(x => x.EntraObjectId == entraObjectId.Trim());

        var total = await query.CountAsync(ct);
        var items = await query.OrderByDescending(x => x.CreatedAt).ThenByDescending(x => x.Id)
            .Skip((number - 1) * size).Take(size)
            .Select(x => new
            {
                x.Id, x.EventType, x.Outcome, x.Severity, x.Source, x.TenantId, x.UserId,
                x.EntraTenantId, x.EntraObjectId, x.CorrelationId, x.DetailsJson, x.CreatedAt
            }).ToListAsync(ct);
        return Results.Ok(new { from = range.Value.Start, to = range.Value.End, page = number, pageSize = size, total, items });
    }

    private static async Task<IResult> Summary(
        PlatformDbContext db,
        DateTimeOffset? from,
        DateTimeOffset? to,
        CancellationToken ct)
    {
        var range = Range(from, to, out var error);
        if (error is not null) return error;
        var query = db.PlatformSecurityEvents.AsNoTracking()
            .Where(x => x.CreatedAt >= range!.Value.Start && x.CreatedAt <= range.Value.End);
        var total = await query.CountAsync(ct);
        var denied = await query.CountAsync(x => x.Outcome == "Denied", ct);
        var failures = await query.CountAsync(x => x.Outcome == "Failure", ct);
        var critical = await query.CountAsync(x => x.Severity == "Critical", ct);
        var tenants = await query.Where(x => x.TenantId != null).Select(x => x.TenantId).Distinct().CountAsync(ct);
        var byType = await query.GroupBy(x => x.EventType)
            .Select(group => new { eventType = group.Key, count = group.Count() })
            .OrderByDescending(x => x.count).Take(20).ToListAsync(ct);
        var byOutcome = await query.GroupBy(x => x.Outcome)
            .Select(group => new { outcome = group.Key, count = group.Count() })
            .OrderByDescending(x => x.count).ToListAsync(ct);
        var daily = await query.GroupBy(x => x.CreatedAt.Date)
            .Select(group => new { date = group.Key, count = group.Count() })
            .OrderBy(x => x.date).ToListAsync(ct);
        return Results.Ok(new
        {
            from = range.Value.Start, to = range.Value.End, total, denied, failures, critical,
            affectedTenants = tenants, byType, byOutcome, daily
        });
    }
}
