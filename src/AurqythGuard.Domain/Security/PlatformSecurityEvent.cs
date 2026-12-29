using AurqythGuard.Domain.Common;

namespace AurqythGuard.Domain.Security;

public sealed class PlatformSecurityEvent : Entity
{
    private PlatformSecurityEvent() { }

    public PlatformSecurityEvent(string eventType, string outcome, string severity, string source,
        Guid? tenantId, Guid? userId, string? entraTenantId, string? entraObjectId,
        string? correlationId, string? detailsJson)
    {
        if (string.IsNullOrWhiteSpace(eventType) || eventType.Trim().Length > 80 ||
            eventType.Any(c => !char.IsAsciiLetterOrDigit(c) && c is not '.' and not '_' and not '-'))
            throw new ArgumentException("A valid security event type up to 80 characters is required.", nameof(eventType));
        if (outcome is not "Success" and not "Denied" and not "Failure")
            throw new ArgumentException("Security event outcome must be Success, Denied or Failure.", nameof(outcome));
        if (severity is not "Info" and not "Warning" and not "Critical")
            throw new ArgumentException("Security event severity must be Info, Warning or Critical.", nameof(severity));
        if (string.IsNullOrWhiteSpace(source) || source.Trim().Length > 40)
            throw new ArgumentException("A security event source up to 40 characters is required.", nameof(source));
        if (entraTenantId?.Length > 128 || entraObjectId?.Length > 128 ||
            correlationId?.Length > 128 || detailsJson?.Length > 2000)
            throw new ArgumentException("Security event metadata exceeds its permitted length.");

        EventType = eventType.Trim();
        Outcome = outcome;
        Severity = severity;
        Source = source.Trim();
        TenantId = tenantId;
        UserId = userId;
        EntraTenantId = entraTenantId;
        EntraObjectId = entraObjectId;
        CorrelationId = correlationId;
        DetailsJson = detailsJson;
    }

    public string EventType { get; private set; } = "";
    public string Outcome { get; private set; } = "Success";
    public string Severity { get; private set; } = "Info";
    public string Source { get; private set; } = "";
    public Guid? TenantId { get; private set; }
    public Guid? UserId { get; private set; }
    public string? EntraTenantId { get; private set; }
    public string? EntraObjectId { get; private set; }
    public string? CorrelationId { get; private set; }
    public string? DetailsJson { get; private set; }
}
