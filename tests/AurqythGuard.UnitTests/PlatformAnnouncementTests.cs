using AurqythGuard.Domain.Organization;

namespace AurqythGuard.UnitTests;

public sealed class PlatformAnnouncementTests
{
    [Fact]
    public void NewAnnouncementStartsAsDraft()
    {
        var announcement = CreateAnnouncement();
        Assert.Equal(PlatformAnnouncementStatus.Draft, announcement.Status);
        Assert.Null(announcement.PublishedAt);
    }

    [Fact]
    public void PublishRecordsPublicationTime()
    {
        var announcement = CreateAnnouncement();
        var publishedAt = DateTimeOffset.UtcNow.AddSeconds(1);
        announcement.Publish(publishedAt);
        Assert.Equal(PlatformAnnouncementStatus.Published, announcement.Status);
        Assert.Equal(publishedAt, announcement.PublishedAt);
    }

    [Fact]
    public void PublishedAnnouncementCannotBePublishedTwice()
    {
        var announcement = CreateAnnouncement();
        announcement.Publish(DateTimeOffset.UtcNow);
        Assert.Throws<InvalidOperationException>(() => announcement.Publish(DateTimeOffset.UtcNow.AddMinutes(1)));
    }

    [Fact]
    public void ExpiredDraftCannotBePublished()
    {
        var announcement = CreateAnnouncement(expiresAt: DateTimeOffset.UtcNow.AddSeconds(-1));
        Assert.Throws<InvalidOperationException>(() => announcement.Publish(DateTimeOffset.UtcNow));
    }

    [Fact]
    public void ArchivedAnnouncementCannotBePublished()
    {
        var announcement = CreateAnnouncement();
        announcement.Publish(DateTimeOffset.UtcNow);
        announcement.Archive();
        Assert.Throws<InvalidOperationException>(() => announcement.Publish(DateTimeOffset.UtcNow.AddMinutes(1)));
    }

    [Fact]
    public void InvalidTitleAndBodyAreRejected()
    {
        Assert.Throws<ArgumentException>(() => new PlatformAnnouncement(null, " ", "Body", PlatformAnnouncementSeverity.Info, "oid", null));
        Assert.Throws<ArgumentException>(() => new PlatformAnnouncement(null, "Title", new string('x', 5001), PlatformAnnouncementSeverity.Info, "oid", null));
    }

    [Fact]
    public void AcknowledgementRequiresAllOwnershipIdentifiers()
    {
        Assert.Throws<ArgumentException>(() => new PlatformAnnouncementAcknowledgement(Guid.Empty, Guid.NewGuid(), Guid.NewGuid(), DateTimeOffset.UtcNow));
    }

    private static PlatformAnnouncement CreateAnnouncement(DateTimeOffset? expiresAt = null) =>
        new(null, "Planned maintenance", "The platform will be unavailable during the scheduled window.", PlatformAnnouncementSeverity.Warning, "entra-object-id", expiresAt);
}
