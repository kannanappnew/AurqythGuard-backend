using AurqythGuard.Domain.Organization;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.Extensions.Logging;

namespace AurqythGuard.Api;

/// <summary>
/// Best-effort append-only security event writer. Authentication must not be denied
/// because the independent telemetry store is temporarily unavailable; failures are
/// recorded to the service log without logging credentials or tokens.
/// </summary>
public sealed class PlatformSecurityEventWriter(
    PlatformDbContext db,
    ILogger<PlatformSecurityEventWriter> logger)
{
    public async Task WriteAsync(
        string eventType,
        string outcome,
        HttpContext context,
        Guid? tenantId = null,
        Guid? userId = null,
        CancellationToken cancellationToken = default)
    {
        var rawClientType = context.Request.Headers["X-Client-Type"].FirstOrDefault();
        var clientType = rawClientType?.Trim().ToLowerInvariant() switch
        {
            "web" => "web",
            "mobile" => "mobile",
            "api" => "api",
            _ => "unknown"
        };
        var userAgent = context.Request.Headers["User-Agent"].ToString();
        if (userAgent.Length > 512) userAgent = userAgent[..512];

        try
        {
            db.PlatformSecurityEvents.Add(new PlatformSecurityEvent(
                tenantId,
                userId,
                eventType,
                outcome,
                clientType,
                string.IsNullOrWhiteSpace(userAgent) ? null : userAgent,
                context.TraceIdentifier,
                DateTimeOffset.UtcNow));
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (Exception exception) when (exception is not OperationCanceledException)
        {
            db.ChangeTracker.Clear();
            logger.LogError(exception,
                "Could not persist platform security event {EventType}/{Outcome}. CorrelationId={CorrelationId}",
                eventType, outcome, context.TraceIdentifier);
        }
    }
}
