using System.Security.Claims;
using AurqythGuard.Api.Api;
using Microsoft.AspNetCore.Http;

namespace AurqythGuard.UnitTests;

public sealed class CurrentActorTests
{
    [Fact]
    public void CustomerPortalSubject_IsNotExposedAsWorkforceUserId()
    {
        var customerId = Guid.NewGuid();
        var tenantId = Guid.NewGuid();
        var actor = CreateActor(
            new Claim(ClaimTypes.NameIdentifier, customerId.ToString()),
            new Claim("sub", customerId.ToString()),
            new Claim("tenant_id", tenantId.ToString()),
            new Claim("customer_id", customerId.ToString()),
            new Claim("customer_portal", "true"));

        Assert.Null(actor.UserId);
        Assert.Null(actor.EmployeeId);
        Assert.Equal(customerId, actor.CustomerId);
        Assert.Equal(tenantId, actor.TenantId);
        Assert.True(actor.IsAuthenticated);
    }

    [Fact]
    public void WorkforceSubject_RemainsAvailableAsUserId()
    {
        var userId = Guid.NewGuid();
        var tenantId = Guid.NewGuid();
        var employeeId = Guid.NewGuid();
        var actor = CreateActor(
            new Claim(ClaimTypes.NameIdentifier, userId.ToString()),
            new Claim("tenant_id", tenantId.ToString()),
            new Claim("employee_id", employeeId.ToString()));

        Assert.Equal(userId, actor.UserId);
        Assert.Equal(employeeId, actor.EmployeeId);
        Assert.Null(actor.CustomerId);
    }

    private static CurrentActor CreateActor(params Claim[] claims)
    {
        var context = new DefaultHttpContext
        {
            User = new ClaimsPrincipal(new ClaimsIdentity(claims, "Bearer"))
        };
        return new CurrentActor(new HttpContextAccessor { HttpContext = context });
    }
}
