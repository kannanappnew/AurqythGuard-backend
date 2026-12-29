using System.Net;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Mvc.Testing;

namespace AurqythGuard.UnitTests;

public sealed class PlatformAnnouncementsApiSmokeTests : IClassFixture<WebApplicationFactory<Program>>
{
    private readonly HttpClient _client;

    public PlatformAnnouncementsApiSmokeTests(WebApplicationFactory<Program> factory) => _client = factory.CreateClient();

    [Theory]
    [InlineData("/api/v1/platform/announcements")]
    [InlineData("/api/v1/platform/announcements?status=Published")]
    public async Task PlatformAnnouncementRead_RequiresPlatformAdministrator(string path)
    {
        var response = await _client.GetAsync(path);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task PlatformAnnouncementCreate_RequiresPlatformAdministrator()
    {
        var response = await _client.PostAsJsonAsync("/api/v1/platform/announcements",
            new { targetTenantId = (Guid?)null, title = "Maintenance", body = "Scheduled maintenance notice.", severity = "Info", expiresAt = (DateTimeOffset?)null });
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task TenantAnnouncementList_RequiresAuthentication()
    {
        var response = await _client.GetAsync("/api/v1/announcements");
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task TenantAnnouncementAcknowledgement_RequiresAuthentication()
    {
        var response = await _client.PostAsync("/api/v1/announcements/00000000-0000-0000-0000-000000000001/acknowledge", null);
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }
}