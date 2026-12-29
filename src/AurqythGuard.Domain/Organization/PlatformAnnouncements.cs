using AurqythGuard.Domain.Common;

namespace AurqythGuard.Domain.Organization;

public enum PlatformAnnouncementStatus { Draft, Published, Archived }
public enum PlatformAnnouncementSeverity { Info, Warning, Critical }

public sealed class PlatformAnnouncement : Entity
{
    private PlatformAnnouncement() { }

    public PlatformAnnouncement(
        Guid? targetTenantId,
        string title,
        string body,
        PlatformAnnouncementSeverity severity,
        string createdByEntraObjectId,
        DateTimeOffset? expiresAt)
    {
        if (targetTenantId == Guid.Empty) throw new ArgumentException("Target tenant cannot be an empty identifier.", nameof(targetTenantId));
        if (string.IsNullOrWhiteSpace(title) || title.Trim().Length > 160)
            throw new ArgumentException("Announcement title is required and cannot exceed 160 characters.", nameof(title));
        if (string.IsNullOrWhiteSpace(body) || body.Trim().Length > 5000)
            throw new ArgumentException("Announcement body is required and cannot exceed 5000 characters.", nameof(body));
        if (!Enum.IsDefined(severity)) throw new ArgumentOutOfRangeException(nameof(severity));
        if (string.IsNullOrWhiteSpace(createdByEntraObjectId) || createdByEntraObjectId.Trim().Length > 128)
            throw new ArgumentException("A platform administrator Entra object ID is required.", nameof(createdByEntraObjectId));

        TargetTenantId = targetTenantId;
        Title = title.Trim();
        Body = body.Trim();
        Severity = severity;
        CreatedByEntraObjectId = createdByEntraObjectId.Trim();
        ExpiresAt = expiresAt;
        Status = PlatformAnnouncementStatus.Draft;
    }

    public Guid? TargetTenantId { get; private set; }
    public string Title { get; private set; } = "";
    public string Body { get; private set; } = "";
    public PlatformAnnouncementSeverity Severity { get; private set; }
    public PlatformAnnouncementStatus Status { get; private set; }
    public DateTimeOffset? PublishedAt { get; private set; }
    public DateTimeOffset? ExpiresAt { get; private set; }
    public string CreatedByEntraObjectId { get; private set; } = "";

    public void Publish(DateTimeOffset publishedAt)
    {
        if (Status != PlatformAnnouncementStatus.Draft)
            throw new InvalidOperationException("Only a draft announcement can be published.");
        if (ExpiresAt is not null && ExpiresAt <= publishedAt)
            throw new InvalidOperationException("An expired announcement cannot be published.");
        Status = PlatformAnnouncementStatus.Published;
        PublishedAt = publishedAt;
        Touch();
    }

    public void Archive()
    {
        if (Status == PlatformAnnouncementStatus.Archived) return;
        if (Status != PlatformAnnouncementStatus.Published)
            throw new InvalidOperationException("Only a published announcement can be archived.");
        Status = PlatformAnnouncementStatus.Archived;
        Touch();
    }
}

public sealed class PlatformAnnouncementAcknowledgement : Entity
{
    private PlatformAnnouncementAcknowledgement() { }

    public PlatformAnnouncementAcknowledgement(Guid announcementId, Guid tenantId, Guid userId, DateTimeOffset acknowledgedAt)
    {
        if (announcementId == Guid.Empty || tenantId == Guid.Empty || userId == Guid.Empty)
            throw new ArgumentException("Announcement, tenant and user are required.");
        AnnouncementId = announcementId;
        TenantId = tenantId;
        UserId = userId;
        AcknowledgedAt = acknowledgedAt;
    }

    public Guid AnnouncementId { get; private set; }
    public Guid TenantId { get; private set; }
    public Guid UserId { get; private set; }
    public DateTimeOffset AcknowledgedAt { get; private set; }
}
