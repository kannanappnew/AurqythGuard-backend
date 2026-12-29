using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using AurqythGuard.Domain.Employees;
using AurqythGuard.Domain.Identity;
using AurqythGuard.Domain.Organization;
using AurqythGuard.Domain.Support;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace AurqythGuard.UnitTests;

[Collection("PostgreSQL shared database")]
public sealed class InvestigationGovernanceApiIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private const string SigningKey = "integration-tests-only-signing-key-at-least-32-bytes";
    private readonly WebApplicationFactory<Program> _factory;
    private readonly string? _setupConnection;
    private readonly string? _runtimeConnection;

    public InvestigationGovernanceApiIntegrationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
        _setupConnection = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        _runtimeConnection = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
        Environment.SetEnvironmentVariable("Jwt__SigningKey", SigningKey);
        Environment.SetEnvironmentVariable("Jwt__Issuer", "AurqythGuard");
        Environment.SetEnvironmentVariable("Jwt__Audience", "AurqythGuardClients");
    }

    [Fact]
    public async Task InvestigationEvidenceCustodyAndIndependentHrDecisionWorkflow_IsTenantAndBranchScoped()
    {
        Assert.False(string.IsNullOrWhiteSpace(_setupConnection),
            "ConnectionStrings__TestSetup must be configured; PostgreSQL integration tests must not silently pass without executing.");
        Assert.False(string.IsNullOrWhiteSpace(_runtimeConnection),
            "ConnectionStrings__Default must be configured; PostgreSQL integration tests must not silently pass without executing.");

        var storageRoot = Path.Combine(Path.GetTempPath(), "aurqythguard-investigation-tests", Guid.NewGuid().ToString("N"));
        Environment.SetEnvironmentVariable("Documents__Root", storageRoot);

        var tenant = new Tenant("Investigation Governance Tenant", "IG" + Guid.NewGuid().ToString("N")[..10]);
        var branch = new Branch(tenant.Id, "Investigation Governance Branch", "IGB" + Guid.NewGuid().ToString("N")[..6], "UTC");
        var subject = NewActiveEmployee(tenant.Id, branch.Id, "SUBJECT");
        var investigatorEmployee = NewActiveEmployee(tenant.Id, branch.Id, "INVESTIGATOR");
        var hrEmployee = NewActiveEmployee(tenant.Id, branch.Id, "HR");
        var investigator = new User(tenant.Id, investigatorEmployee.Id, investigatorEmployee.Email,
            "integration-test-hash", "Investigation Officer");
        var hrReviewer = new User(tenant.Id, hrEmployee.Id, hrEmployee.Email,
            "integration-test-hash", "Independent HR Reviewer");
        var ticket = new SupportTicket(tenant.Id, branch.Id, investigator.Id, null,
            "Evidence review", "Validate investigation evidence and finding governance.", "Access", "High");
        var investigation = new SupportInvestigation(tenant.Id, branch.Id, ticket.Id, investigator.Id,
            "Attendance investigation", "Review the supporting evidence and record an employee-linked finding.");
        Guid evidenceEntryId = Guid.Empty;
        Guid hrReviewEvidenceId = Guid.Empty;
        string? evidenceStorageKey = null;

        var setupOptions = new DbContextOptionsBuilder<AppDbContext>()
            .UseNpgsql(_setupConnection)
            .Options;

        try
        {
            await using (var setup = new AppDbContext(setupOptions))
            {
                var plan = await setup.SubscriptionPlans.IgnoreQueryFilters().OrderBy(x => x.Code).FirstAsync();
                setup.Tenants.Add(tenant);
                await setup.SaveChangesAsync();
                setup.Branches.Add(branch);
                await setup.SaveChangesAsync();
                setup.Employees.AddRange(subject, investigatorEmployee, hrEmployee);
                await setup.SaveChangesAsync();
                setup.Users.AddRange(investigator, hrReviewer);
                setup.TenantSubscriptions.Add(new TenantSubscription(tenant.Id, plan.Id,
                    SubscriptionBillingCycle.Monthly, DateTimeOffset.UtcNow.AddDays(-1),
                    DateTimeOffset.UtcNow.AddDays(30), null));
                setup.SupportTickets.Add(ticket);
                await setup.SaveChangesAsync();
                setup.SupportInvestigations.Add(investigation);
                await setup.SaveChangesAsync();
            }

            using var investigatorClient = CreateClientFor(investigator, tenant.Id, investigatorEmployee.Id,
                "support.investigate", "branch.access.all");
            using var hrClient = CreateClientFor(hrReviewer, tenant.Id, hrEmployee.Id,
                "investigation.decisions.review", "branch.access.all");

            var pdf = Encoding.ASCII.GetBytes("%PDF-1.7\nAurqythGuard investigation evidence\n%%EOF");
            using (var form = new MultipartFormDataContent())
            {
                var file = new ByteArrayContent(pdf);
                file.Headers.ContentType = new MediaTypeHeaderValue("application/pdf");
                form.Add(file, "file", "investigation-evidence.pdf");
                form.Add(new StringContent("Original evidence for the investigated event."), "description");
                using var upload = await investigatorClient.PostAsync(
                    $"/api/v1/support/investigations/{investigation.Id}/evidence", form);
                var uploadBody = await upload.Content.ReadAsStringAsync();
                Assert.True(upload.StatusCode == HttpStatusCode.Created,
                    $"Investigation evidence upload returned {(int)upload.StatusCode}: {uploadBody}");
                using var uploadJson = System.Text.Json.JsonDocument.Parse(uploadBody);
                evidenceEntryId = uploadJson.RootElement.GetProperty("id").GetGuid();
                Assert.Equal("Verified", uploadJson.RootElement.GetProperty("integrityStatus").GetString());
                Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(pdf)),
                    uploadJson.RootElement.GetProperty("sha256").GetString());
            }

            using (var download = await investigatorClient.GetAsync(
                $"/api/v1/support/investigations/{investigation.Id}/evidence/{evidenceEntryId}"))
            {
                Assert.Equal(HttpStatusCode.OK, download.StatusCode);
                Assert.True(download.Headers.CacheControl?.Private == true);
                Assert.True(download.Headers.CacheControl?.NoStore == true);
                Assert.Equal("nosniff", download.Headers.GetValues("X-Content-Type-Options").Single());
                Assert.Equal(pdf, await download.Content.ReadAsByteArrayAsync());
            }

            using (var custody = await investigatorClient.GetAsync(
                $"/api/v1/support/investigations/{investigation.Id}/evidence/{evidenceEntryId}/custody"))
            {
                Assert.Equal(HttpStatusCode.OK, custody.StatusCode);
                var body = await custody.Content.ReadAsStringAsync();
                Assert.Contains("Uploaded", body);
                Assert.Contains("Downloaded", body);
            }

            await using (var setup = new AppDbContext(setupOptions))
            {
                var evidence = await setup.InvestigationEvidenceRecords.IgnoreQueryFilters()
                    .SingleAsync(x => x.EntryId == evidenceEntryId && x.InvestigationId == investigation.Id);
                evidenceStorageKey = evidence.StorageKey;
            }
            Assert.False(string.IsNullOrWhiteSpace(evidenceStorageKey));
            await File.WriteAllBytesAsync(Path.Combine(storageRoot, evidenceStorageKey!),
                Encoding.ASCII.GetBytes("%PDF-1.7\nchanged evidence payload"));
            using (var tampered = await investigatorClient.GetAsync(
                $"/api/v1/support/investigations/{investigation.Id}/evidence/{evidenceEntryId}"))
            {
                Assert.Equal(HttpStatusCode.Conflict, tampered.StatusCode);
                Assert.Contains("evidence_integrity_mismatch", await tampered.Content.ReadAsStringAsync());
            }
            using (var custodyAfterTamper = await investigatorClient.GetAsync(
                $"/api/v1/support/investigations/{investigation.Id}/evidence/{evidenceEntryId}/custody"))
            {
                Assert.Equal(HttpStatusCode.OK, custodyAfterTamper.StatusCode);
                Assert.Contains("IntegrityMismatch", await custodyAfterTamper.Content.ReadAsStringAsync());
            }

            await using (var immutableEvidenceCheck = new AppDbContext(setupOptions))
            {
                var evidence = await immutableEvidenceCheck.InvestigationEvidenceRecords.IgnoreQueryFilters()
                    .SingleAsync(x => x.EntryId == evidenceEntryId && x.InvestigationId == investigation.Id);
                Assert.Equal("Verified", evidence.IntegrityStatus);
                Assert.True(await immutableEvidenceCheck.InvestigationEvidenceCustody.IgnoreQueryFilters()
                    .AnyAsync(x => x.EntryId == evidenceEntryId && x.EventType == "IntegrityMismatch"));
            }

            using (var detailAfterTamper = await investigatorClient.GetAsync(
                $"/api/v1/support/investigations/{investigation.Id}"))
            {
                Assert.Equal(HttpStatusCode.OK, detailAfterTamper.StatusCode);
                Assert.Contains("IntegrityMismatch", await detailAfterTamper.Content.ReadAsStringAsync());
            }

            using (var cleanEvidenceForm = new MultipartFormDataContent())
            {
                var cleanFile = new ByteArrayContent(pdf);
                cleanFile.Headers.ContentType = new MediaTypeHeaderValue("application/pdf");
                cleanEvidenceForm.Add(cleanFile, "file", "hr-review-evidence.pdf");
                cleanEvidenceForm.Add(new StringContent("Separate verified evidence for the independent HR review."), "description");
                using var cleanUpload = await investigatorClient.PostAsync(
                    $"/api/v1/support/investigations/{investigation.Id}/evidence", cleanEvidenceForm);
                var cleanUploadBody = await cleanUpload.Content.ReadAsStringAsync();
                Assert.True(cleanUpload.StatusCode == HttpStatusCode.Created,
                    $"Verified HR-review evidence upload returned {(int)cleanUpload.StatusCode}: {cleanUploadBody}");
                using var cleanUploadJson = System.Text.Json.JsonDocument.Parse(cleanUploadBody);
                hrReviewEvidenceId = cleanUploadJson.RootElement.GetProperty("id").GetGuid();
            }

            using var findingResponse = await investigatorClient.PostAsJsonAsync(
                $"/api/v1/support/investigations/{investigation.Id}/entries",
                new { entryType = "Finding", body = "The recorded attendance entry conflicts with the approved shift record.", subjectEmployeeId = subject.Id });
            var findingBody = await findingResponse.Content.ReadAsStringAsync();
            Assert.True(findingResponse.StatusCode == HttpStatusCode.Created,
                $"Finding creation returned {(int)findingResponse.StatusCode}: {findingBody}");
            using var findingJson = System.Text.Json.JsonDocument.Parse(findingBody);
            var findingEntryId = findingJson.RootElement.GetProperty("id").GetGuid();

            using var decisionResponse = await investigatorClient.PostAsJsonAsync(
                $"/api/v1/support/investigations/{investigation.Id}/decisions",
                new
                {
                    findingEntryId,
                    employeeId = subject.Id,
                    recommendation = "FurtherReview",
                    rationale = "The source records conflict and require a separate HR assessment."
                });
            var decisionBody = await decisionResponse.Content.ReadAsStringAsync();
            Assert.True(decisionResponse.StatusCode == HttpStatusCode.Created,
                $"Decision recommendation returned {(int)decisionResponse.StatusCode}: {decisionBody}");
            using var decisionJson = System.Text.Json.JsonDocument.Parse(decisionBody);
            var decisionId = decisionJson.RootElement.GetProperty("id").GetGuid();

            using var decisionAuthorWithReviewPermission = CreateClientFor(investigator, tenant.Id, investigatorEmployee.Id,
                "support.investigate", "investigation.decisions.review", "branch.access.all");

            using (var selfReview = await decisionAuthorWithReviewPermission.PostAsJsonAsync(
                $"/api/v1/support/investigation-decisions/{decisionId}/review",
                new { decision = "Accepted", note = "Attempted self-review." }))
            {
                Assert.Equal(HttpStatusCode.Conflict, selfReview.StatusCode);
                Assert.Contains("independent_review_required", await selfReview.Content.ReadAsStringAsync());
            }

            // HR-only users can discover pending work without receiving investigation read permission.
            using (var pendingQueue = await hrClient.GetAsync("/api/v1/support/investigation-decisions/pending"))
            {
                var queueBody = await pendingQueue.Content.ReadAsStringAsync();
                Assert.True(pendingQueue.StatusCode == HttpStatusCode.OK,
                    $"HR pending-review queue returned {(int)pendingQueue.StatusCode}: {queueBody}");
                Assert.Contains(decisionId.ToString(), queueBody);
                Assert.Contains("Attendance investigation", queueBody);
                Assert.Contains("The recorded attendance entry conflicts", queueBody);
                Assert.Contains(hrReviewEvidenceId.ToString(), queueBody);
                Assert.Contains("IntegrityMismatch", queueBody);
            }

            // The person who made the recommendation never sees it in their own HR review queue.
            using (var selfQueue = await decisionAuthorWithReviewPermission.GetAsync("/api/v1/support/investigation-decisions/pending"))
            {
                Assert.Equal(HttpStatusCode.OK, selfQueue.StatusCode);
                Assert.Contains("\"total\":0", await selfQueue.Content.ReadAsStringAsync());
            }

            using (var hrEvidence = await hrClient.GetAsync(
                $"/api/v1/support/investigation-decisions/{decisionId}/evidence/{hrReviewEvidenceId}"))
            {
                Assert.Equal(HttpStatusCode.OK, hrEvidence.StatusCode);
                Assert.True(hrEvidence.Headers.CacheControl?.Private == true);
                Assert.True(hrEvidence.Headers.CacheControl?.NoStore == true);
                Assert.Equal(pdf, await hrEvidence.Content.ReadAsByteArrayAsync());
            }

            using (var tamperedHrEvidence = await hrClient.GetAsync(
                $"/api/v1/support/investigation-decisions/{decisionId}/evidence/{evidenceEntryId}"))
            {
                Assert.Equal(HttpStatusCode.Conflict, tamperedHrEvidence.StatusCode);
                Assert.Contains("evidence_integrity_mismatch", await tamperedHrEvidence.Content.ReadAsStringAsync());
            }

            using (var hrCustody = await investigatorClient.GetAsync(
                $"/api/v1/support/investigations/{investigation.Id}/evidence/{hrReviewEvidenceId}/custody"))
            {
                Assert.Equal(HttpStatusCode.OK, hrCustody.StatusCode);
                Assert.Contains("Downloaded", await hrCustody.Content.ReadAsStringAsync());
            }

            using var investigatorWithoutReviewPermission = CreateClientFor(investigator, tenant.Id, investigatorEmployee.Id,
                "support.investigate", "branch.access.all");
            using (var forbiddenQueue = await investigatorWithoutReviewPermission.GetAsync("/api/v1/support/investigation-decisions/pending"))
                Assert.Equal(HttpStatusCode.Forbidden, forbiddenQueue.StatusCode);

            // The HR reviewer intentionally has only the dedicated investigation decision review permission, not support.investigate or hr.manage.
            using (var hrReview = await hrClient.PostAsJsonAsync(
                $"/api/v1/support/investigation-decisions/{decisionId}/review",
                new { decision = "Accepted", note = "Independent HR reviewer validated the evidence and proportional next step." }))
            {
                var reviewBody = await hrReview.Content.ReadAsStringAsync();
                Assert.True(hrReview.StatusCode == HttpStatusCode.OK,
                    $"HR-only review returned {(int)hrReview.StatusCode}: {reviewBody}");
                Assert.Contains("Accepted", reviewBody);
            }

            using (var repeatReview = await hrClient.PostAsJsonAsync(
                $"/api/v1/support/investigation-decisions/{decisionId}/review",
                new { decision = "Rejected", note = "A second review is not allowed." }))
            {
                Assert.Equal(HttpStatusCode.Conflict, repeatReview.StatusCode);
            }

            using (var noLongerPending = await hrClient.GetAsync("/api/v1/support/investigation-decisions/pending"))
            {
                Assert.Equal(HttpStatusCode.OK, noLongerPending.StatusCode);
                Assert.Contains("\"total\":0", await noLongerPending.Content.ReadAsStringAsync());
            }

            using (var detail = await investigatorClient.GetAsync($"/api/v1/support/investigations/{investigation.Id}"))
            {
                Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
                var body = await detail.Content.ReadAsStringAsync();
                Assert.Contains("Accepted", body);
                Assert.Contains("\"decisionReviews\":0", body);
            }

            using (var close = await investigatorClient.PatchAsJsonAsync(
                $"/api/v1/support/investigations/{investigation.Id}/close",
                new { disposition = "Further HR review completed", rationale = "The evidence and independent HR outcome are recorded; no outstanding workflow remains." }))
            {
                var closeBody = await close.Content.ReadAsStringAsync();
                Assert.True(close.StatusCode == HttpStatusCode.OK,
                    $"Investigation closure returned {(int)close.StatusCode}: {closeBody}");
                Assert.Contains("Closed", closeBody);
            }
        }
        finally
        {
            await using var cleanup = new AppDbContext(setupOptions);
            await cleanup.InvestigationDecisionReviews.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.InvestigationDecisions.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.InvestigationEvidenceCustody.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.InvestigationEvidenceRecords.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.SupportInvestigationEntries.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.InvestigationAppeals.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.InvestigationExplanationRequests.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.InvestigationCustomerConfirmations.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.SupportInvestigations.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.SupportTickets.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.AuditEntries.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.TenantSubscriptions.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.Users.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.Employees.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.Branches.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.Tenants.IgnoreQueryFilters()
                .Where(x => x.Id == tenant.Id).ExecuteDeleteAsync();
            if (Directory.Exists(storageRoot)) Directory.Delete(storageRoot, recursive: true);
        }
    }

    private HttpClient CreateClientFor(User user, Guid tenantId, Guid employeeId, params string[] permissions)
    {
        var claims = new List<Claim>
        {
            new(ClaimTypes.NameIdentifier, user.Id.ToString()),
            new("tenant_id", tenantId.ToString()),
            new("employee_id", employeeId.ToString()),
            new("security_stamp", user.SecurityStamp)
        };
        claims.AddRange(permissions.Select(permission => new Claim("permission", permission)));
        var credentials = new SigningCredentials(new SymmetricSecurityKey(Encoding.UTF8.GetBytes(SigningKey)),
            SecurityAlgorithms.HmacSha256);
        var token = new JwtSecurityToken("AurqythGuard", "AurqythGuardClients", claims,
            DateTime.UtcNow.AddMinutes(-1), DateTime.UtcNow.AddMinutes(5), credentials);
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization =
            new AuthenticationHeaderValue("Bearer", new JwtSecurityTokenHandler().WriteToken(token));
        return client;
    }

    private static Employee NewActiveEmployee(Guid tenantId, Guid branchId, string suffix)
    {
        var employee = new Employee(tenantId, branchId,
            "I" + suffix[..Math.Min(4, suffix.Length)] + Guid.NewGuid().ToString("N")[..7],
            "Investigation", suffix,
            "investigation-" + suffix.ToLowerInvariant() + "-" + Guid.NewGuid().ToString("N")[..8] + "@example.test",
            "000");
        employee.Activate(DateOnly.FromDateTime(DateTime.UtcNow));
        return employee;
    }
}
