using AurqythGuard.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Api;

public static class PlatformSecurityTelemetryEndpoints
{
    public static IEndpointRouteBuilder MapPlatformSecurityTelemetryEndpoints(this IEndpointRouteBuilder app)
    {
        var platform = app.MapGroup("/api/v1/platform/security").RequireAuthorization("platform-admin");
        platform.MapGet("/events", ListEvents);
        platform.MapGet("/summary", Summary);
        return app;
    }

    private static async Task<IResult> ListEvents(
        PlatformDbContext db,
        string? eventType,
        string? outcome,
        string? clientType,
        Guid? tenantId,
        DateTimeOffset? from,
        DateTimeOffset? to,
        int? page,
        int? pageSize,
        CancellationToken ct)
    {
        var range = GetRange(from, to);
        if (range.Error is not null) return Results.BadRequest(new { code = "invalid_date_range", message = range.Error });
        var number = Math.Clamp(page ?? 1, 1, 100000);
        var size = Math.Clamp(pageSize ?? 50, 1, 100);
        var query = db.PlatformSecurityEvents.AsNoTracking()
            .Where(x => x.OccurredAt >= range.Start && x.OccurredAt <= range.End);
        if (!string.IsNullOrWhiteSpace(eventType))
        {
            var filter = eventType.Trim();
            query = query.Where(x => x.EventType == filter);
        }
        if (!string.IsNullOrWhiteSpace(outcome))
        {
            var filter = outcome.Trim();
            query = query.Where(x => x.Outcome == filter);
        }
        if (!string.IsNullOrWhiteSpace(clientType))
        {
            var filter = clientType.Trim().ToLowerInvariant();
            query = query.Where(x => x.ClientType == filter);
        }
        if (tenantId is Guid tenant) query = query.Where(x => x.TenantId == tenant);

        var total = await query.CountAsync(ct);
        var items = await query
            .OrderByDescending(x => x.OccurredAt).ThenByDescending(x => x.Id)
            .Skip((number - 1) * size).Take(size)
            .Select(x => new
            {
                x.Id,
                x.TenantId,
                x.UserId,
                x.EventType,
                x.Outcome,
                x.ClientType,
                x.UserAgent,
                x.CorrelationId,
                x.OccurredAt
            }).ToListAsync(ct);
        return Results.Ok(new { from = range.Start, to = range.End, page = number, pageSize = size, total, items });
    }

    private static async Task<IResult> Summary(
        PlatformDbContext db,
        DateTimeOffset? from,
        DateTimeOffset? to,
        CancellationToken ct)
    {
        var range = GetRange(from, to);
        if (range.Error is not null) return Results.BadRequest(new { code = "invalid_date_range", message = range.Error });
        var query = db.PlatformSecurityEvents.AsNoTracking()
            .Where(x => x.OccurredAt >= range.Start && x.OccurredAt <= range.End);
        var total = await query.CountAsync(ct);
        var failures = await query.CountAsync(x => x.Outcome != "succeeded", ct);
        var successful = total - failures;
        var eventTypes = await query.GroupBy(x => x.EventType)
            .Select(group => new { eventType = group.Key, count = group.Count() })
            .OrderByDescending(x => x.count).Take(20).ToListAsync(ct);
        var outcomes = await query.GroupBy(x => x.Outcome)
            .Select(group => new { outcome = group.Key, count = group.Count() })
            .OrderByDescending(x => x.count).ToListAsync(ct);
        var clients = await query.GroupBy(x => x.ClientType)
            .Select(group => new { clientType = group.Key, count = group.Count() })
            .OrderByDescending(x => x.count).ToListAsync(ct);
        var daily = await query.GroupBy(x => x.OccurredAt.Date)
            .Select(group => new { date = group.Key, count = group.Count() })
            .OrderBy(x => x.date).ToListAsync(ct);
        return Results.Ok(new { from = range.Start, to = range.End, total, successful, failures, eventTypes, outcomes, clients, daily });
    }

    private static (DateTimeOffset Start, DateTimeOffset End, string? Error) GetRange(DateTimeOffset? from, DateTimeOffset? to)
    {
        var now = DateTimeOffset.UtcNow;
        var end = to ?? now;
        var start = from ?? end.AddDays(-30);
        if (start > end || end - start > TimeSpan.FromDays(90) || end > now.AddMinutes(5))
            return (start, end, "Security telemetry range must be ordered, no longer than 90 days, and cannot be in the future.");
        return (start, end, null);
    }
}
