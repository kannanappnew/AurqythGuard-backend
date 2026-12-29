using AurqythGuard.Domain.Common;

namespace AurqythGuard.Domain.Support;

public sealed class InvestigationEvidenceRecord : Entity
{
    private InvestigationEvidenceRecord() { }

    public InvestigationEvidenceRecord(Guid tenantId, Guid investigationId, Guid branchId, Guid entryId,
        Guid uploadedByUserId, string storageKey, string fileName, string contentType, long sizeBytes, string sha256)
    {
        if (tenantId == Guid.Empty || investigationId == Guid.Empty || branchId == Guid.Empty ||
            entryId == Guid.Empty || uploadedByUserId == Guid.Empty)
            throw new ArgumentException("Investigation evidence ownership identifiers are required.");
        if (string.IsNullOrWhiteSpace(storageKey) || storageKey.Length > 128)
            throw new ArgumentException("A private storage key is required.", nameof(storageKey));
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Trim().Length > 240)
            throw new ArgumentException("An evidence file name up to 240 characters is required.", nameof(fileName));
        if (contentType is not "application/pdf" and not "image/png" and not "image/jpeg")
            throw new ArgumentException("Unsupported evidence media type.", nameof(contentType));
        if (sizeBytes is <= 0 or > 25L * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(sizeBytes));
        if (sha256.Length != 64 || sha256.Any(c => !Uri.IsHexDigit(c)))
            throw new ArgumentException("A SHA-256 digest is required.", nameof(sha256));

        TenantId = tenantId;
        InvestigationId = investigationId;
        BranchId = branchId;
        EntryId = entryId;
        UploadedByUserId = uploadedByUserId;
        StorageKey = storageKey;
        FileName = Path.GetFileName(fileName.Trim());
        ContentType = contentType;
        SizeBytes = sizeBytes;
        Sha256 = sha256.ToUpperInvariant();
        IntegrityStatus = "Verified";
    }

    public Guid TenantId { get; private set; }
    public Guid InvestigationId { get; private set; }
    public Guid BranchId { get; private set; }
    public Guid EntryId { get; private set; }
    public Guid UploadedByUserId { get; private set; }
    public string StorageKey { get; private set; } = "";
    public string FileName { get; private set; } = "";
    public string ContentType { get; private set; } = "";
    public long SizeBytes { get; private set; }
    public string? Sha256 { get; private set; }
    public string IntegrityStatus { get; private set; } = "Verified";

    public void MarkIntegrityMismatch()
    {
        if (IntegrityStatus != "Verified") return;
        IntegrityStatus = "IntegrityMismatch";
        Touch();
    }
}

public sealed class InvestigationEvidenceCustody : Entity
{
    private InvestigationEvidenceCustody() { }

    public InvestigationEvidenceCustody(Guid tenantId, Guid investigationId, Guid entryId,
        Guid actorUserId, string eventType, string? correlationId)
    {
        if (tenantId == Guid.Empty || investigationId == Guid.Empty || entryId == Guid.Empty || actorUserId == Guid.Empty)
            throw new ArgumentException("Custody ownership identifiers are required.");
        if (eventType is not "Uploaded" and not "Downloaded" and not "IntegrityMismatch" and not "LegacyUnverifiedDownload")
            throw new ArgumentException("Unsupported evidence custody event.", nameof(eventType));
        if (correlationId?.Length > 128)
            throw new ArgumentException("Correlation identifier is too long.", nameof(correlationId));
        TenantId = tenantId;
        InvestigationId = investigationId;
        EntryId = entryId;
        ActorUserId = actorUserId;
        EventType = eventType;
        CorrelationId = correlationId;
    }

    public Guid TenantId { get; private set; }
    public Guid InvestigationId { get; private set; }
    public Guid EntryId { get; private set; }
    public Guid ActorUserId { get; private set; }
    public string EventType { get; private set; } = "";
    public string? CorrelationId { get; private set; }
    public DateTimeOffset OccurredAt => CreatedAt;
}

public sealed class InvestigationDecision : Entity
{
    private InvestigationDecision() { }

    public InvestigationDecision(Guid tenantId, Guid investigationId, Guid branchId, Guid findingEntryId,
        Guid employeeId, Guid recommendedByUserId, string recommendation, string rationale)
    {
        if (tenantId == Guid.Empty || investigationId == Guid.Empty || branchId == Guid.Empty ||
            findingEntryId == Guid.Empty || employeeId == Guid.Empty || recommendedByUserId == Guid.Empty)
            throw new ArgumentException("Decision ownership identifiers are required.");
        if (recommendation is not "NoAction" and not "Coaching" and not "WrittenWarning" and not "FurtherReview")
            throw new ArgumentException("Recommendation must be NoAction, Coaching, WrittenWarning or FurtherReview.");
        if (string.IsNullOrWhiteSpace(rationale) || rationale.Trim().Length > 3000)
            throw new ArgumentException("A rationale up to 3000 characters is required.");
        TenantId = tenantId;
        InvestigationId = investigationId;
        BranchId = branchId;
        FindingEntryId = findingEntryId;
        EmployeeId = employeeId;
        RecommendedByUserId = recommendedByUserId;
        Recommendation = recommendation;
        Rationale = rationale.Trim();
    }

    public Guid TenantId { get; private set; }
    public Guid InvestigationId { get; private set; }
    public Guid BranchId { get; private set; }
    public Guid FindingEntryId { get; private set; }
    public Guid EmployeeId { get; private set; }
    public Guid RecommendedByUserId { get; private set; }
    public string Recommendation { get; private set; } = "";
    public string Rationale { get; private set; } = "";
}

public sealed class InvestigationDecisionReview : Entity
{
    private InvestigationDecisionReview() { }

    public InvestigationDecisionReview(Guid tenantId, Guid investigationDecisionId, Guid reviewerUserId,
        string decision, string note)
    {
        if (tenantId == Guid.Empty || investigationDecisionId == Guid.Empty || reviewerUserId == Guid.Empty)
            throw new ArgumentException("Decision review ownership identifiers are required.");
        if (decision is not "Accepted" and not "Rejected")
            throw new ArgumentException("Decision review must be Accepted or Rejected.");
        if (string.IsNullOrWhiteSpace(note) || note.Trim().Length > 2000)
            throw new ArgumentException("An HR review note up to 2000 characters is required.");
        TenantId = tenantId;
        InvestigationDecisionId = investigationDecisionId;
        ReviewerUserId = reviewerUserId;
        Decision = decision;
        Note = note.Trim();
        ReviewedAt = DateTimeOffset.UtcNow;
    }

    public Guid TenantId { get; private set; }
    public Guid InvestigationDecisionId { get; private set; }
    public Guid ReviewerUserId { get; private set; }
    public string Decision { get; private set; } = "";
    public string Note { get; private set; } = "";
    public DateTimeOffset ReviewedAt { get; private set; }
}
