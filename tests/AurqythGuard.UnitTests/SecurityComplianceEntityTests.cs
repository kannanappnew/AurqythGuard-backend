using AurqythGuard.Domain.Compliance;
using AurqythGuard.Domain.Security;
using Xunit;

namespace AurqythGuard.UnitTests;

public sealed class SecurityComplianceEntityTests
{
    [Fact]
    public void Platform_security_event_accepts_only_a_bounded_allowlisted_shape()
    {
        var item = new PlatformSecurityEvent("password_login_denied", "Denied", "Warning", "password",
            Guid.NewGuid(), Guid.NewGuid(), null, null, "trace-1", "{\"stage\":\"password_verification\"}");

        Assert.Equal("password_login_denied", item.EventType);
        Assert.Equal("Denied", item.Outcome);
        Assert.Equal("Warning", item.Severity);
        Assert.Null(item.EntraObjectId);
    }

    [Theory]
    [InlineData("Raw password", "Success", "Info", "password")]
    [InlineData("valid_event", "Unknown", "Info", "password")]
    [InlineData("valid_event", "Success", "High", "password")]
    [InlineData("valid_event", "Success", "Info", "")]
    public void Platform_security_event_rejects_invalid_envelopes(
        string eventType, string outcome, string severity, string source)
    {
        Assert.Throws<ArgumentException>(() => new PlatformSecurityEvent(eventType, outcome, severity, source,
            null, null, null, null, null, null));
    }

    [Fact]
    public void Compliance_control_is_internal_catalogue_and_can_only_be_deactivated()
    {
        var control = new ComplianceControl("ag-sec-001", "AurqythGuard Internal",
            "Identity review", "Retain access review evidence.", "Security");
        Assert.Equal("AG-SEC-001", control.Code);
        Assert.True(control.IsActive);
        control.Deactivate();
        Assert.False(control.IsActive);
        control.Deactivate();
        Assert.False(control.IsActive);
    }

    [Fact]
    public void Compliance_evidence_requires_digest_and_review_rationale()
    {
        var tenant = Guid.NewGuid();
        var evidence = new ComplianceEvidence(tenant, Guid.NewGuid(), null, Guid.NewGuid(),
            "access-review.pdf", "application/pdf", 128, new string('A', 64),
            "some-random-storage-key.bin", "Quarterly access review evidence.");

        Assert.Equal("Submitted", evidence.Status);
        Assert.Throws<ArgumentException>(() => evidence.Review("Accepted", "reviewer-oid", " "));
        evidence.Review("Accepted", "reviewer-oid", "Control owner verified the attached record.");
        Assert.Equal("Accepted", evidence.Status);
        Assert.NotNull(evidence.ReviewedAt);
        Assert.Throws<InvalidOperationException>(() => evidence.Review("Rejected", "reviewer-oid", "Duplicate review"));
    }

    [Fact]
    public void Compliance_evidence_rejects_unsupported_media_and_invalid_digest()
    {
        Assert.Throws<ArgumentException>(() => new ComplianceEvidence(Guid.NewGuid(), Guid.NewGuid(),
            null, Guid.NewGuid(), "payload.exe", "application/octet-stream", 100,
            new string('A', 64), "key.bin", "Evidence file."));
        Assert.Throws<ArgumentException>(() => new ComplianceEvidence(Guid.NewGuid(), Guid.NewGuid(),
            null, Guid.NewGuid(), "record.pdf", "application/pdf", 100,
            "not-a-sha", "key.bin", "Evidence file."));
    }
}
