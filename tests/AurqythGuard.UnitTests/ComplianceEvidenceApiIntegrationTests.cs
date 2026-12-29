using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using AurqythGuard.Domain.Employees;
using AurqythGuard.Domain.Identity;
using AurqythGuard.Domain.Organization;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;
using Npgsql;

namespace AurqythGuard.UnitTests;

[Collection("PostgreSQL shared database")]
public sealed class ComplianceEvidenceApiIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private const string SigningKey = "integration-tests-only-signing-key-at-least-32-bytes";
    private readonly WebApplicationFactory<Program> _factory;
    private readonly string? _setupConnection;
    private readonly string? _runtimeConnection;

    public ComplianceEvidenceApiIntegrationTests(WebApplicationFactory<Program> factory)
    {
        _factory = factory;
        _setupConnection = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        _runtimeConnection = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
        Environment.SetEnvironmentVariable("Jwt__SigningKey", SigningKey);
        Environment.SetEnvironmentVariable("Jwt__Issuer", "AurqythGuard");
        Environment.SetEnvironmentVariable("Jwt__Audience", "AurqythGuardClients");
    }

    [Fact]
    public async Task ComplianceEvidence_UploadsListsDownloadsAndRejectsCrossTenantOrTamperedContent()
    {
        Assert.False(string.IsNullOrWhiteSpace(_setupConnection),
            "ConnectionStrings__TestSetup must be configured; PostgreSQL integration tests must not silently pass without executing.");
        Assert.False(string.IsNullOrWhiteSpace(_runtimeConnection),
            "ConnectionStrings__Default must be configured; PostgreSQL integration tests must not silently pass without executing.");

        var storageRoot = Path.Combine(Path.GetTempPath(), "aurqythguard-compliance-tests", Guid.NewGuid().ToString("N"));
        Environment.SetEnvironmentVariable("Documents__Root", storageRoot);

        var tenantA = new Tenant("Compliance API Tenant A", "CA" + Guid.NewGuid().ToString("N")[..10]);
        var tenantB = new Tenant("Compliance API Tenant B", "CB" + Guid.NewGuid().ToString("N")[..10]);
        var branchA = new Branch(tenantA.Id, "Compliance Branch A", "CCA" + Guid.NewGuid().ToString("N")[..6], "UTC");
        var branchB = new Branch(tenantB.Id, "Compliance Branch B", "CCB" + Guid.NewGuid().ToString("N")[..6], "UTC");
        var employeeA = NewActiveEmployee(tenantA.Id, branchA.Id, "A");
        var employeeB = NewActiveEmployee(tenantB.Id, branchB.Id, "B");
        var userA = new User(tenantA.Id, employeeA.Id, employeeA.Email, "integration-test-hash", "Compliance Admin A");
        var userB = new User(tenantB.Id, employeeB.Id, employeeB.Email, "integration-test-hash", "Compliance Admin B");
        var controlId = Guid.Parse("04000000-0000-4000-8000-000000000001");
        Guid evidenceId = Guid.Empty;
        string? storageKey = null;

        var setupOptions = new DbContextOptionsBuilder<AppDbContext>()
            .UseNpgsql(_setupConnection)
            .Options;

        try
        {
            await using (var setup = new AppDbContext(setupOptions))
            {
                var plan = await setup.SubscriptionPlans.IgnoreQueryFilters().OrderBy(x => x.Code).FirstAsync();
                Assert.True(await setup.ComplianceControls.IgnoreQueryFilters().AnyAsync(x => x.Id == controlId && x.IsActive));
                setup.Tenants.AddRange(tenantA, tenantB);
                await setup.SaveChangesAsync();
                setup.Branches.AddRange(branchA, branchB);
                await setup.SaveChangesAsync();
                setup.Employees.AddRange(employeeA, employeeB);
                await setup.SaveChangesAsync();
                setup.Users.AddRange(userA, userB);
                setup.TenantSubscriptions.AddRange(
                    new TenantSubscription(tenantA.Id, plan.Id, SubscriptionBillingCycle.Monthly,
                        DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), null),
                    new TenantSubscription(tenantB.Id, plan.Id, SubscriptionBillingCycle.Monthly,
                        DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(30), null));
                await setup.SaveChangesAsync();
            }

            using var adminA = CreateClientFor(userA, tenantA.Id, employeeA.Id,
                "documents.read", "documents.manage", "branch.access.all");
            using var adminB = CreateClientFor(userB, tenantB.Id, employeeB.Id,
                "documents.read", "documents.manage", "branch.access.all");

            using var branchResponse = await adminA.GetAsync("/api/v1/compliance/branches");
            Assert.Equal(HttpStatusCode.OK, branchResponse.StatusCode);
            using var branchJson = await branchResponse.Content.ReadFromJsonAsync<BranchListResponse>();
            Assert.NotNull(branchJson);
            Assert.Contains(branchJson.Items, branch => branch.Id == branchA.Id);
            Assert.DoesNotContain(branchJson.Items, branch => branch.Id == branchB.Id);

            var pdf = Encoding.ASCII.GetBytes("%PDF-1.7\nAurqythGuard compliance evidence integration test\n%%EOF");
            using var badContent = new MultipartFormDataContent();
            var badPart = new ByteArrayContent(Encoding.ASCII.GetBytes("not a PDF"));
            badPart.Headers.ContentType = new MediaTypeHeaderValue("application/pdf");
            badContent.Add(badPart, "file", "invalid.pdf");
            badContent.Add(new StringContent(controlId.ToString()), "controlId");
            badContent.Add(new StringContent(branchA.Id.ToString()), "branchId");
            badContent.Add(new StringContent("Invalid signature test"), "description");
            var badUpload = await adminA.PostAsync("/api/v1/compliance/evidence", badContent);
            Assert.Equal(HttpStatusCode.BadRequest, badUpload.StatusCode);
            Assert.Contains("invalid_compliance_file_signature", await badUpload.Content.ReadAsStringAsync());

            using var content = new MultipartFormDataContent();
            var filePart = new ByteArrayContent(pdf);
            filePart.Headers.ContentType = new MediaTypeHeaderValue("application/pdf");
            content.Add(filePart, "file", "quarterly-access-review.pdf");
            content.Add(new StringContent(controlId.ToString()), "controlId");
            content.Add(new StringContent(branchA.Id.ToString()), "branchId");
            content.Add(new StringContent("Quarterly access review evidence for the branch."), "description");

            using var upload = await adminA.PostAsync("/api/v1/compliance/evidence", content);
            var uploadBody = await upload.Content.ReadAsStringAsync();
            Assert.True(upload.StatusCode == HttpStatusCode.Created,
                $"Compliance evidence upload returned {(int)upload.StatusCode}: {uploadBody}");
            using var uploadJson = System.Text.Json.JsonDocument.Parse(uploadBody);
            evidenceId = uploadJson.RootElement.GetProperty("id").GetGuid();
            var expectedDigest = Convert.ToHexString(SHA256.HashData(pdf));
            Assert.Equal(expectedDigest, uploadJson.RootElement.GetProperty("sha256").GetString());
            Assert.Equal("Submitted", uploadJson.RootElement.GetProperty("status").GetString());

            using var list = await adminA.GetAsync("/api/v1/compliance/evidence?page=1&pageSize=50");
            Assert.Equal(HttpStatusCode.OK, list.StatusCode);
            var listBody = await list.Content.ReadAsStringAsync();
            Assert.Contains(evidenceId.ToString(), listBody);
            Assert.Contains(expectedDigest, listBody);

            using var download = await adminA.GetAsync($"/api/v1/compliance/evidence/{evidenceId}/download");
            Assert.Equal(HttpStatusCode.OK, download.StatusCode);
            Assert.Equal(new[] { "private", "no-store" },
                download.Headers.CacheControl?.ToString()?.Split(", ", StringSplitOptions.RemoveEmptyEntries));
            Assert.Equal("nosniff", download.Headers.GetValues("X-Content-Type-Options").Single());
            Assert.Equal(pdf, await download.Content.ReadAsByteArrayAsync());

            using var crossTenant = await adminB.GetAsync($"/api/v1/compliance/evidence/{evidenceId}/download");
            Assert.Equal(HttpStatusCode.NotFound, crossTenant.StatusCode);

            await using (var setup = new AppDbContext(setupOptions))
            {
                var evidence = await setup.ComplianceEvidence.IgnoreQueryFilters()
                    .SingleAsync(x => x.Id == evidenceId && x.TenantId == tenantA.Id);
                storageKey = evidence.StorageKey;
            }
            Assert.False(string.IsNullOrWhiteSpace(storageKey));
            await File.WriteAllBytesAsync(Path.Combine(storageRoot, storageKey!), Encoding.ASCII.GetBytes("%PDF-1.7\ntampered content"));
            using var tampered = await adminA.GetAsync($"/api/v1/compliance/evidence/{evidenceId}/download");
            Assert.Equal(HttpStatusCode.Conflict, tampered.StatusCode);
            Assert.Contains("compliance_evidence_integrity_failed", await tampered.Content.ReadAsStringAsync());
        }
        finally
        {
            await using var cleanup = new AppDbContext(setupOptions);
            await cleanup.AuditEntries.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenantA.Id || x.TenantId == tenantB.Id).ExecuteDeleteAsync();
            await cleanup.ComplianceEvidence.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenantA.Id || x.TenantId == tenantB.Id).ExecuteDeleteAsync();
            await cleanup.TenantSubscriptions.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenantA.Id || x.TenantId == tenantB.Id).ExecuteDeleteAsync();
            await cleanup.Users.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenantA.Id || x.TenantId == tenantB.Id).ExecuteDeleteAsync();
            await cleanup.Employees.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenantA.Id || x.TenantId == tenantB.Id).ExecuteDeleteAsync();
            await cleanup.Branches.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenantA.Id || x.TenantId == tenantB.Id).ExecuteDeleteAsync();
            await cleanup.Tenants.IgnoreQueryFilters()
                .Where(x => x.Id == tenantA.Id || x.Id == tenantB.Id).ExecuteDeleteAsync();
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

    private sealed record BranchListResponse(List<BranchItem> Items);
    private sealed record BranchItem(Guid Id, string Name, string Code);

    private static Employee NewActiveEmployee(Guid tenantId, Guid branchId, string suffix)
    {
        var employee = new Employee(tenantId, branchId,
            "C" + suffix + Guid.NewGuid().ToString("N")[..7],
            "Compliance", "Employee " + suffix,
            "compliance-" + suffix.ToLowerInvariant() + "-" + Guid.NewGuid().ToString("N")[..8] + "@example.test",
            "000");
        employee.Activate(DateOnly.FromDateTime(DateTime.UtcNow));
        return employee;
    }
}
