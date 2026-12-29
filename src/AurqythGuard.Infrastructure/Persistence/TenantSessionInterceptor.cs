using System.Data.Common;
using Microsoft.EntityFrameworkCore.Diagnostics;

namespace AurqythGuard.Infrastructure.Persistence;

public sealed class TenantSessionInterceptor(ITenantContext tenantContext) : DbConnectionInterceptor
{
    public override async Task ConnectionOpenedAsync(DbConnection connection, ConnectionEndEventData eventData,
        CancellationToken cancellationToken = default)
    {
        await using var command = connection.CreateCommand();
        command.CommandText = "SELECT set_config('app.tenant_id', @tenant_id, false), set_config('app.user_id', @user_id, false);";
        var parameter = command.CreateParameter();
        parameter.ParameterName = "tenant_id";
        parameter.Value = tenantContext.TenantId?.ToString("D") ?? string.Empty;
        command.Parameters.Add(parameter);
        var userParameter = command.CreateParameter();
        userParameter.ParameterName = "user_id";
        userParameter.Value = tenantContext.UserId?.ToString("D") ?? string.Empty;
        command.Parameters.Add(userParameter);
        await command.ExecuteScalarAsync(cancellationToken);
        await base.ConnectionOpenedAsync(connection, eventData, cancellationToken);
    }
}
