using System.IdentityModel.Tokens.Jwt;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using AurqythGuard.Domain.Customers;
using AurqythGuard.Domain.Organization;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.AspNetCore.Mvc.Testing;
using AurqythGuard.Infrastructure.Security;
using Microsoft.EntityFrameworkCore;
using Microsoft.IdentityModel.Tokens;

namespace AurqythGuard.UnitTests;

[Collection("PostgreSQL shared database")]
public sealed class CustomerSupportApiIntegrationTests : IClassFixture<WebApplicationFactory<Program>>
{
    private const string SigningKey = "integration-tests-only-signing-key-at-least-32-bytes";
    private readonly WebApplicationFactory<Program> _factory;
    private readonly string? _setupConnection;
    private readonly string? _runtimeConnection;

    public CustomerSupportApiIntegrationTests(WebApplicationFactory<Program> factory)
    {
        Environment.SetEnvironmentVariable("Jwt__SigningKey", SigningKey);
        Environment.SetEnvironmentVariable("Jwt__Issuer", "AurqythGuard");
        Environment.SetEnvironmentVariable("Jwt__Audience", "AurqythGuardClients");
        _factory = factory;
        using (_factory.CreateClient()) { }
        _setupConnection = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        _runtimeConnection = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
    }

    [Fact]
    public async Task CustomerCanCreateAndReplyToOnlyOwnTicketWithinAssignedBranch()
    {
        Assert.False(string.IsNullOrWhiteSpace(_setupConnection),
            "ConnectionStrings__TestSetup must be configured; PostgreSQL integration tests must not silently pass without executing.");
        Assert.False(string.IsNullOrWhiteSpace(_runtimeConnection),
            "ConnectionStrings__Default must be configured; PostgreSQL integration tests must not silently pass without executing.");

        var tenant = new Tenant("Customer Support Tenant", "CS" + Guid.NewGuid().ToString("N")[..10]);
        var branch = new Branch(tenant.Id, "Customer Support Branch", "CSB" + Guid.NewGuid().ToString("N")[..6], "UTC");
        var otherBranch = new Branch(tenant.Id, "Other Customer Branch", "COB" + Guid.NewGuid().ToString("N")[..6], "UTC");
        var customer = new Customer(tenant.Id, branch.Id, "C" + Guid.NewGuid().ToString("N")[..10].ToUpperInvariant(),
            "Support Customer", "support-customer-" + Guid.NewGuid().ToString("N")[..8] + "@example.test", "+919900000000");
        var otherCustomer = new Customer(tenant.Id, otherBranch.Id, "C" + Guid.NewGuid().ToString("N")[..10].ToUpperInvariant(),
            "Other Customer", "other-customer-" + Guid.NewGuid().ToString("N")[..8] + "@example.test", "+919900000001");
        Guid? ticketId = null;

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
                setup.Branches.AddRange(branch, otherBranch);
                await setup.SaveChangesAsync();
                setup.Customers.AddRange(customer, otherCustomer);
                setup.TenantSubscriptions.Add(new TenantSubscription(tenant.Id, plan.Id,
                    SubscriptionBillingCycle.Monthly, DateTimeOffset.UtcNow.AddDays(-1),
                    DateTimeOffset.UtcNow.AddDays(30), null));
                await setup.SaveChangesAsync();
            }

            using var customerClient = CreateCustomerClient(customer.Id, tenant.Id);
            using var otherCustomerClient = CreateCustomerClient(otherCustomer.Id, tenant.Id);

            using var identity = await customerClient.GetAsync("/api/v1/identity/me");
            Assert.Equal(HttpStatusCode.OK, identity.StatusCode);
            using (var identityJson = System.Text.Json.JsonDocument.Parse(await identity.Content.ReadAsStringAsync()))
            {
                Assert.Equal("Customer", identityJson.RootElement.GetProperty("role").GetString());
                Assert.True(identityJson.RootElement.GetProperty("userId").ValueKind == System.Text.Json.JsonValueKind.Null);
                Assert.Equal(customer.Id, identityJson.RootElement.GetProperty("customerId").GetGuid());
            }

            using var profile = await customerClient.GetAsync("/api/v1/customer/profile");
            Assert.Equal(HttpStatusCode.OK, profile.StatusCode);

            using var workforceAttendance = await customerClient.GetAsync("/api/v1/attendance/me");
            Assert.Equal(HttpStatusCode.Forbidden, workforceAttendance.StatusCode);
            using var workforceSessions = await customerClient.GetAsync("/api/v1/identity/sessions");
            Assert.Equal(HttpStatusCode.Forbidden, workforceSessions.StatusCode);

            using var spoofedBranch = await customerClient.PostAsJsonAsync("/api/v1/support/tickets", new
            {
                branchId = otherBranch.Id,
                subject = "Branch spoof attempt",
                description = "This request must not be associated with another branch.",
                category = "Account",
                priority = "Normal"
            });
            Assert.Equal(HttpStatusCode.Forbidden, spoofedBranch.StatusCode);

            using var create = await customerClient.PostAsJsonAsync("/api/v1/support/tickets", new
            {
                subject = "Question about my visit",
                description = "Please confirm the service visit scheduled for my business.",
                category = "Visit",
                priority = "Normal"
            });
            var createBody = await create.Content.ReadAsStringAsync();
            Assert.True(create.StatusCode == HttpStatusCode.Created,
                $"Customer support creation returned {(int)create.StatusCode}: {createBody}");
            using var created = System.Text.Json.JsonDocument.Parse(createBody);
            ticketId = created.RootElement.GetProperty("id").GetGuid();
            Assert.Equal(branch.Id, created.RootElement.GetProperty("branchId").GetGuid());

            using var mine = await customerClient.GetAsync("/api/v1/support/tickets/me");
            Assert.Equal(HttpStatusCode.OK, mine.StatusCode);
            Assert.Contains(ticketId.Value.ToString(), await mine.Content.ReadAsStringAsync());

            using var detail = await customerClient.GetAsync($"/api/v1/support/tickets/{ticketId}");
            Assert.Equal(HttpStatusCode.OK, detail.StatusCode);
            Assert.Contains("Question about my visit", await detail.Content.ReadAsStringAsync());

            using var crossCustomer = await otherCustomerClient.GetAsync($"/api/v1/support/tickets/{ticketId}");
            Assert.Equal(HttpStatusCode.NotFound, crossCustomer.StatusCode);

            using var internalReply = await customerClient.PostAsJsonAsync($"/api/v1/support/tickets/{ticketId}/messages", new
            {
                body = "This must not become an internal staff note.",
                isInternal = true
            });
            Assert.Equal(HttpStatusCode.Forbidden, internalReply.StatusCode);

            using var reply = await customerClient.PostAsJsonAsync($"/api/v1/support/tickets/{ticketId}/messages", new
            {
                body = "Thank you. I can provide more details if required.",
                isInternal = false
            });
            Assert.Equal(HttpStatusCode.Created, reply.StatusCode);

            using var queue = await customerClient.GetAsync("/api/v1/support/tickets");
            Assert.Equal(HttpStatusCode.Forbidden, queue.StatusCode);

            await using (var deactivate = new AppDbContext(setupOptions))
            {
                var activeCustomer = await deactivate.Customers.IgnoreQueryFilters()
                    .SingleAsync(x => x.Id == customer.Id && x.TenantId == tenant.Id);
                activeCustomer.Deactivate();
                await deactivate.SaveChangesAsync();
            }

            using var inactiveProfile = await customerClient.GetAsync("/api/v1/customer/profile");
            Assert.Equal(HttpStatusCode.Unauthorized, inactiveProfile.StatusCode);
        }
        finally
        {
            await using var cleanup = new AppDbContext(setupOptions);
            if (ticketId is Guid id)
            {
                await cleanup.SupportTicketMessages.IgnoreQueryFilters()
                    .Where(x => x.TicketId == id && x.TenantId == tenant.Id).ExecuteDeleteAsync();
                await cleanup.SupportTickets.IgnoreQueryFilters()
                    .Where(x => x.Id == id && x.TenantId == tenant.Id).ExecuteDeleteAsync();
            }
            await cleanup.AuditEntries.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.TenantSubscriptions.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.Customers.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.Branches.IgnoreQueryFilters()
                .Where(x => x.TenantId == tenant.Id).ExecuteDeleteAsync();
            await cleanup.Tenants.IgnoreQueryFilters()
                .Where(x => x.Id == tenant.Id).ExecuteDeleteAsync();
        }
    }

    private HttpClient CreateCustomerClient(Guid customerId, Guid tenantId)
    {
        var tokenService = new TokenService(new JwtOptions
        {
            Issuer = "AurqythGuard",
            Audience = "AurqythGuardClients",
            SigningKey = SigningKey,
            AccessTokenMinutes = 15,
            RefreshTokenDays = 30
        });
        var token = tokenService.CreateCustomerAccessToken(customerId, tenantId);
        var client = _factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }
}
