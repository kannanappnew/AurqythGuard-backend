using AurqythGuard.Domain.Support;
using Xunit;

namespace AurqythGuard.UnitTests;

public sealed class InvestigationGovernanceRecordTests
{
    [Fact]
    public void Investigation_evidence_custody_events_are_append_only_domain_records()
    {
        var item = new InvestigationEvidenceCustody(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), "Uploaded", "trace-1");
        Assert.Equal("Uploaded", item.EventType);
        Assert.Equal("trace-1", item.CorrelationId);
        Assert.Throws<ArgumentException>(() => new InvestigationEvidenceCustody(Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "Deleted", null));
    }

    [Theory]
    [InlineData("NoAction")]
    [InlineData("Coaching")]
    [InlineData("WrittenWarning")]
    [InlineData("FurtherReview")]
    public void Investigation_decision_recommendation_requires_rationale(string recommendation)
    {
        var item = new InvestigationDecision(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), recommendation, "Reasoned human review.");
        Assert.Equal(recommendation, item.Recommendation);
    }

    [Fact]
    public void Investigation_decision_rejects_invalid_recommendation()
    {
        Assert.Throws<ArgumentException>(() => new InvestigationDecision(Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(), "TerminateAutomatically",
            "No automated employment decision is permitted."));
    }

    [Fact]
    public void Evidence_record_moves_from_verified_to_integrity_mismatch_once()
    {
        var record = new InvestigationEvidenceRecord(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), "private-object.bin", "evidence.pdf", "application/pdf",
            1024, new string('A', 64));

        Assert.Equal("Verified", record.IntegrityStatus);
        record.MarkIntegrityMismatch();
        Assert.Equal("IntegrityMismatch", record.IntegrityStatus);
        record.MarkIntegrityMismatch();
        Assert.Equal("IntegrityMismatch", record.IntegrityStatus);
    }

    [Fact]
    public void HR_review_must_have_a_decision_and_reason()
    {
        var review = new InvestigationDecisionReview(Guid.NewGuid(), Guid.NewGuid(), Guid.NewGuid(),
            "Accepted", "Separate HR reviewer validated policy and evidence.");
        Assert.Equal("Accepted", review.Decision);
        Assert.NotEqual(Guid.Empty, review.ReviewerUserId);
        Assert.Throws<ArgumentException>(() => new InvestigationDecisionReview(Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), "Maybe", "Not a valid review outcome."));
        Assert.Throws<ArgumentException>(() => new InvestigationDecisionReview(Guid.NewGuid(),
            Guid.NewGuid(), Guid.NewGuid(), "Rejected", " "));
    }
}
