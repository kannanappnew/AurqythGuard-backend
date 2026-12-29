using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AurqythGuard.UnitTests;

public sealed class PlatformAuditTelemetryApiSmokeTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client;
    public PlatformAuditTelemetryApiSmokeTests(WebApplicationFactory<Program> factory) => _client = factory.CreateClient();

    [Theory]
    [InlineData("/api/v1/platform/audit/events")]
    [InlineData("/api/v1/platform/audit/summary")]
    [InlineData("/api/v1/platform/security/events")]
    [InlineData("/api/v1/platform/security/summary")]
    [InlineData("/api/v1/platform/compliance/controls")]
    [InlineData("/api/v1/platform/compliance/evidence")]
    public async Task PlatformSecurityAndAuditTelemetry_RequiresPlatformAuthentication(string path)
    {
        var response = await _client.GetAsync(path);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}

public sealed class ComplianceAndInvestigationApiSmokeTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client;
    public ComplianceAndInvestigationApiSmokeTests(WebApplicationFactory<Program> factory) => _client = factory.CreateClient();

    [Theory]
    [InlineData("/api/v1/compliance/controls")]
    [InlineData("/api/v1/compliance/evidence")]
    [InlineData("/api/v1/support/investigation-decisions/pending")]
    [InlineData("/api/v1/support/investigation-decisions/00000000-0000-4000-8000-000000000001/evidence/00000000-0000-4000-8000-000000000002")]
    [InlineData("/api/v1/support/investigations/00000000-0000-4000-8000-000000000001/decisions")]
    [InlineData("/api/v1/support/investigations/00000000-0000-4000-8000-000000000001/evidence/00000000-0000-4000-8000-000000000002/custody")]
    public async Task TenantComplianceAndInvestigationRoutes_RequireAuthentication(string path)
    {
        var response = await _client.GetAsync(path);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
