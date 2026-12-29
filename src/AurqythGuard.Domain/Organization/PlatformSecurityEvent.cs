using AurqythGuard.Domain.Common;

namespace AurqythGuard.Domain.Organization;

/// <summary>
/// Redacted security telemetry for platform-wide incident review. This entity deliberately
/// excludes credentials, tokens, MFA codes, full request bodies and raw customer data.
/// </summary>
public sealed class PlatformSecurityEvent : Entity
{
    private PlatformSecurityEvent() { }

    public PlatformSecurityEvent(
        Guid? tenantId,
        Guid? userId,
        string eventType,
        string outcome,
        string clientType,
        string? userAgent,
        string? correlationId,
        DateTimeOffset occurredAt)
    {
        if (tenantId == Guid.Empty) throw new ArgumentException("Tenant identifier cannot be empty.", nameof(tenantId));
        if (userId == Guid.Empty) throw new ArgumentException("User identifier cannot be empty.", nameof(userId));
        if (string.IsNullOrWhiteSpace(eventType) || eventType.Trim().Length > 100)
            throw new ArgumentException("Event type is required and cannot exceed 100 characters.", nameof(eventType));
        if (string.IsNullOrWhiteSpace(outcome) || outcome.Trim().Length > 32)
            throw new ArgumentException("Outcome is required and cannot exceed 32 characters.", nameof(outcome));
        if (string.IsNullOrWhiteSpace(clientType) || clientType.Trim().Length > 24)
            throw new ArgumentException("Client type is required and cannot exceed 24 characters.", nameof(clientType));
        if (userAgent?.Length > 512) throw new ArgumentException("User agent cannot exceed 512 characters.", nameof(userAgent));
        if (correlationId?.Length > 128) throw new ArgumentException("Correlation ID cannot exceed 128 characters.", nameof(correlationId));

        TenantId = tenantId;
        UserId = userId;
        EventType = eventType.Trim();
        Outcome = outcome.Trim();
        ClientType = clientType.Trim();
        UserAgent = userAgent;
        CorrelationId = correlationId;
        OccurredAt = occurredAt;
    }

    public Guid? TenantId { get; private set; }
    public Guid? UserId { get; private set; }
    public string EventType { get; private set; } = "";
    public string Outcome { get; private set; } = "";
    public string ClientType { get; private set; } = "";
    public string? UserAgent { get; private set; }
    public string? CorrelationId { get; private set; }
    public DateTimeOffset OccurredAt { get; private set; }
}
