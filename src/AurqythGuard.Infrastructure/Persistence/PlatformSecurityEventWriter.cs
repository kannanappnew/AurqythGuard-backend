using AurqythGuard.Domain.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace AurqythGuard.Infrastructure.Persistence;

/// <summary>
/// Persists privacy-minimised authentication and security events in the platform-only ledger.
/// Callers must supply allow-listed metadata, never credentials, tokens, emails or raw IPs.
/// </summary>
public sealed class PlatformSecurityEventWriter(
    PlatformDbContext db,
    ILogger<PlatformSecurityEventWriter> logger)
{
    public async Task WriteAsync(
        string eventType,
        string outcome,
        string severity,
        string source,
        Guid? tenantId,
        Guid? userId,
        string? entraTenantId,
        string? entraObjectId,
        string? correlationId,
        string? detailsJson,
        CancellationToken cancellationToken)
    {
        try
        {
            db.PlatformSecurityEvents.Add(new PlatformSecurityEvent(
                eventType, outcome, severity, source, tenantId, userId,
                entraTenantId, entraObjectId, correlationId, detailsJson));
            await db.SaveChangesAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception exception)
        {
            db.ChangeTracker.Clear();
            logger.LogError(exception,
                "Platform security telemetry write failed for event type {EventType} and correlation {CorrelationId}.",
                eventType, correlationId);
        }
    }
}
