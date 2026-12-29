using AurqythGuard.Infrastructure.Persistence;

namespace AurqythGuard.UnitTests;

public sealed class TenantContextTests
{
    [Fact]
    public void New_scope_has_no_tenant()
    {
        var context = new TenantContext();
        Assert.Null(context.TenantId);
    }

    [Fact]
    public void New_scope_has_no_user()
    {
        var context = new TenantContext();
        Assert.Null(context.UserId);
    }

    [Fact]
    public void SetUser_stores_the_validated_user()
    {
        var context = new TenantContext();
        var userId = Guid.NewGuid();
        context.SetUser(userId);
        Assert.Equal(userId, context.UserId);
    }

    [Fact]
    public void Setting_the_same_user_more_than_once_is_idempotent()
    {
        var context = new TenantContext();
        var userId = Guid.NewGuid();
        context.SetUser(userId);
        context.SetUser(userId);
        Assert.Equal(userId, context.UserId);
    }

    [Fact]
    public void User_cannot_be_changed_within_a_scope()
    {
        var context = new TenantContext();
        context.SetUser(Guid.NewGuid());
        Assert.Throws<InvalidOperationException>(() => context.SetUser(Guid.NewGuid()));
    }

    [Fact]
    public void Empty_user_identifier_is_rejected()
    {
        var context = new TenantContext();
        Assert.Throws<ArgumentException>(() => context.SetUser(Guid.Empty));
        Assert.Null(context.UserId);
    }

    [Fact]
    public void SetTenant_stores_the_validated_tenant()
    {
        var context = new TenantContext();
        var tenantId = Guid.NewGuid();
        context.SetTenant(tenantId);
        Assert.Equal(tenantId, context.TenantId);
    }

    [Fact]
    public void Setting_the_same_tenant_more_than_once_is_idempotent()
    {
        var context = new TenantContext();
        var tenantId = Guid.NewGuid();
        context.SetTenant(tenantId);
        context.SetTenant(tenantId);
        Assert.Equal(tenantId, context.TenantId);
    }

    [Fact]
    public void Tenant_cannot_be_changed_within_a_scope()
    {
        var context = new TenantContext();
        context.SetTenant(Guid.NewGuid());
        Assert.Throws<InvalidOperationException>(() => context.SetTenant(Guid.NewGuid()));
    }

    [Fact]
    public void Empty_tenant_identifier_is_rejected()
    {
        var context = new TenantContext();
        Assert.Throws<ArgumentException>(() => context.SetTenant(Guid.Empty));
        Assert.Null(context.TenantId);
    }
}
