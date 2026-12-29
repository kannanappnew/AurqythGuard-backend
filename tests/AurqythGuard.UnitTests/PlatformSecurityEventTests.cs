using AurqythGuard.Domain.Organization;

namespace AurqythGuard.UnitTests;

public sealed class PlatformSecurityEventTests
{
    [Fact]
    public void SecurityEventAcceptsRedactedIdentityMetadata()
    {
        var item = new PlatformSecurityEvent(Guid.NewGuid(), Guid.NewGuid(),
            "identity.login.failed", "bad_password", "web", "Mozilla/5.0", "trace-123",
            DateTimeOffset.UtcNow);

        Assert.Equal("identity.login.failed", item.EventType);
        Assert.Equal("bad_password", item.Outcome);
        Assert.Equal("web", item.ClientType);
        Assert.NotEqual(Guid.Empty, item.Id);
    }

    [Fact]
    public void SecurityEventAllowsUnauthenticatedAttemptWithoutTenantOrUser()
    {
        var item = new PlatformSecurityEvent(null, null,
            "identity.login.failed", "unknown_tenant", "unknown", null, "trace-123",
            DateTimeOffset.UtcNow);

        Assert.Null(item.TenantId);
        Assert.Null(item.UserId);
    }

    [Theory]
    [InlineData("", "failed", "web")]
    [InlineData("identity.login.failed", "", "web")]
    [InlineData("identity.login.failed", "bad_password", "")]
    public void SecurityEventRejectsMissingClassification(string eventType, string outcome, string clientType)
    {
        Assert.Throws<ArgumentException>(() => new PlatformSecurityEvent(null, null,
            eventType, outcome, clientType, null, null, DateTimeOffset.UtcNow));
    }

    [Fact]
    public void SecurityEventRejectsOversizedUserAgent()
    {
        Assert.Throws<ArgumentException>(() => new PlatformSecurityEvent(null, null,
            "identity.login.failed", "bad_password", "web", new string('a', 513), null,
            DateTimeOffset.UtcNow));
    }
}
