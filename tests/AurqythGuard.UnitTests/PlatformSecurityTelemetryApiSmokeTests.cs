using System.Net;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AurqythGuard.UnitTests;

public sealed class PlatformSecurityTelemetryApiSmokeTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client;
    public PlatformSecurityTelemetryApiSmokeTests(WebApplicationFactory<Program> factory) => _client = factory.CreateClient();

    [Fact]
    public async Task SecurityEventFeed_RequiresPlatformAdministrator()
    {
        var response = await _client.GetAsync("/api/v1/platform/security/events");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task SecuritySummary_RequiresPlatformAdministrator()
    {
        var response = await _client.GetAsync("/api/v1/platform/security/summary");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}
