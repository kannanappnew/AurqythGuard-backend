using AurqythGuard.Domain.Common;

namespace AurqythGuard.Domain.Compliance;

public sealed class ComplianceControl : Entity
{
    private ComplianceControl() { }

    public ComplianceControl(string code, string framework, string title, string description, string owner)
    {
        Code = Validate(code, 64, nameof(code)).ToUpperInvariant();
        Framework = Validate(framework, 80, nameof(framework));
        Title = Validate(title, 200, nameof(title));
        Description = Validate(description, 2000, nameof(description));
        Owner = Validate(owner, 80, nameof(owner));
        IsActive = true;
    }

    public string Code { get; private set; } = "";
    public string Framework { get; private set; } = "";
    public string Title { get; private set; } = "";
    public string Description { get; private set; } = "";
    public string Owner { get; private set; } = "";
    public bool IsActive { get; private set; }

    public void Deactivate()
    {
        if (!IsActive) return;
        IsActive = false;
        Touch();
    }

    private static string Validate(string? value, int maxLength, string name)
    {
        var result = value?.Trim() ?? "";
        if (result.Length == 0 || result.Length > maxLength)
            throw new ArgumentException($"A value between 1 and {maxLength} characters is required.", name);
        return result;
    }
}

public sealed class ComplianceEvidence : Entity
{
    private ComplianceEvidence() { }

    public ComplianceEvidence(Guid tenantId, Guid controlId, Guid? branchId, Guid uploadedByUserId,
        string fileName, string contentType, long sizeBytes, string sha256, string storageKey, string description)
    {
        if (tenantId == Guid.Empty || controlId == Guid.Empty || uploadedByUserId == Guid.Empty ||
            (branchId == Guid.Empty))
            throw new ArgumentException("Tenant, control and uploader are required.");
        if (string.IsNullOrWhiteSpace(fileName) || fileName.Trim().Length > 240)
            throw new ArgumentException("A file name up to 240 characters is required.");
        if (contentType is not "application/pdf" and not "image/png" and not "image/jpeg")
            throw new ArgumentException("Only PDF, PNG and JPEG evidence is supported.");
        if (sizeBytes is <= 0 or > 25L * 1024 * 1024)
            throw new ArgumentOutOfRangeException(nameof(sizeBytes));
        if (sha256.Length != 64 || sha256.Any(c => !Uri.IsHexDigit(c)))
            throw new ArgumentException("A SHA-256 digest is required.", nameof(sha256));
        if (string.IsNullOrWhiteSpace(storageKey) || storageKey.Length > 128)
            throw new ArgumentException("A private storage key is required.", nameof(storageKey));
        if (string.IsNullOrWhiteSpace(description) || description.Trim().Length > 2000)
            throw new ArgumentException("An evidence description up to 2000 characters is required.", nameof(description));

        TenantId = tenantId;
        ControlId = controlId;
        BranchId = branchId;
        UploadedByUserId = uploadedByUserId;
        FileName = Path.GetFileName(fileName.Trim());
        ContentType = contentType;
        SizeBytes = sizeBytes;
        Sha256 = sha256.ToUpperInvariant();
        StorageKey = storageKey;
        Description = description.Trim();
        Status = "Submitted";
    }

    public Guid TenantId { get; private set; }
    public Guid ControlId { get; private set; }
    public Guid? BranchId { get; private set; }
    public Guid UploadedByUserId { get; private set; }
    public string FileName { get; private set; } = "";
    public string ContentType { get; private set; } = "";
    public long SizeBytes { get; private set; }
    public string Sha256 { get; private set; } = "";
    public string StorageKey { get; private set; } = "";
    public string Description { get; private set; } = "";
    public string Status { get; private set; } = "Submitted";
    public string? ReviewedByEntraObjectId { get; private set; }
    public DateTimeOffset? ReviewedAt { get; private set; }
    public string? ReviewNote { get; private set; }

    public void Review(string decision, string reviewerEntraObjectId, string note)
    {
        if (Status != "Submitted")
            throw new InvalidOperationException("Only submitted compliance evidence can be reviewed.");
        if (decision is not "Accepted" and not "Rejected")
            throw new ArgumentException("Decision must be Accepted or Rejected.", nameof(decision));
        if (string.IsNullOrWhiteSpace(reviewerEntraObjectId) || reviewerEntraObjectId.Trim().Length > 128)
            throw new ArgumentException("A platform reviewer identity is required.", nameof(reviewerEntraObjectId));
        if (string.IsNullOrWhiteSpace(note) || note.Trim().Length > 2000)
            throw new ArgumentException("A review rationale up to 2000 characters is required.", nameof(note));

        Status = decision;
        ReviewedByEntraObjectId = reviewerEntraObjectId.Trim();
        ReviewedAt = DateTimeOffset.UtcNow;
        ReviewNote = note.Trim();
        Touch();
    }
}
