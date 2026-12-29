using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Infrastructure.Persistence;

public interface ITenantContext
{
    Guid? TenantId { get; }
    Guid? UserId { get; }
    void SetTenant(Guid tenantId);
    void SetUser(Guid userId);
    Task ApplyAsync(AppDbContext db, Guid tenantId, CancellationToken cancellationToken);
}

public sealed class TenantContext : ITenantContext
{
    public Guid? TenantId { get; private set; }
    public Guid? UserId { get; private set; }

    public async Task ApplyAsync(AppDbContext db, Guid tenantId, CancellationToken cancellationToken)
    {
        SetTenant(tenantId);
        await db.Database.ExecuteSqlInterpolatedAsync(
            $"SELECT set_config('app.tenant_id', {tenantId.ToString("D")}, false)", cancellationToken);
    }

    public void SetUser(Guid userId)
    {
        if (userId == Guid.Empty) throw new ArgumentException("A non-empty user identifier is required.", nameof(userId));
        if (UserId is Guid current && current != userId)
            throw new InvalidOperationException("The authenticated user context cannot be changed within a request scope.");
        UserId = userId;
    }

    public void SetTenant(Guid tenantId)
    {
        if (tenantId == Guid.Empty) throw new ArgumentException("A non-empty tenant identifier is required.", nameof(tenantId));
        if (TenantId is Guid current && current != tenantId)
            throw new InvalidOperationException("The tenant context cannot be changed within a request scope.");
        TenantId = tenantId;
    }
}
