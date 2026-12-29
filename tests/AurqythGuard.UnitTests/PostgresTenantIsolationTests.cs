using Npgsql;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.UnitTests;

public sealed class PostgresTenantIsolationTests
{
    [Fact]
    public async Task App_role_can_only_read_and_write_rows_for_its_current_tenant()
    {
        var appConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
        if (string.IsNullOrWhiteSpace(appConnectionString))
            return;

        var setupConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        Assert.False(string.IsNullOrWhiteSpace(setupConnectionString),
            "ConnectionStrings__TestSetup is required when PostgreSQL integration tests are enabled.");

        var suffix = Guid.NewGuid().ToString("N");
        var tenantA = Guid.NewGuid();
        var tenantB = Guid.NewGuid();
        var branchA = Guid.NewGuid();
        var branchB = Guid.NewGuid();

        try
        {
            await using (var setup = new NpgsqlConnection(setupConnectionString))
            {
                await setup.OpenAsync();
                await using var command = new NpgsqlCommand("""
                    INSERT INTO tenants (id, created_at, updated_at, version, name, code, is_active)
                    VALUES
                      (@tenant_a, now(), now(), 1, 'RLS Tenant A', @code_a, true),
                      (@tenant_b, now(), now(), 1, 'RLS Tenant B', @code_b, true);

                    INSERT INTO branches
                      (id, created_at, updated_at, version, tenant_id, name, code, time_zone_id, is_active)
                    VALUES
                      (@branch_a, now(), now(), 1, @tenant_a, 'RLS Branch A', 'A', 'UTC', true),
                      (@branch_b, now(), now(), 1, @tenant_b, 'RLS Branch B', 'B', 'UTC', true);
                    """, setup);
                command.Parameters.AddWithValue("tenant_a", tenantA);
                command.Parameters.AddWithValue("tenant_b", tenantB);
                command.Parameters.AddWithValue("branch_a", branchA);
                command.Parameters.AddWithValue("branch_b", branchB);
                command.Parameters.AddWithValue("code_a", "RA" + suffix[..10]);
                command.Parameters.AddWithValue("code_b", "RB" + suffix[..10]);
                await command.ExecuteNonQueryAsync();
            }

            await using var app = new NpgsqlConnection(appConnectionString);
            await app.OpenAsync();

            // Without a tenant GUC, the application role must see neither tenant's branch.
            await using (var noContext = new NpgsqlCommand(
                "SELECT count(*) FROM public.branches WHERE id IN (@branch_a, @branch_b)", app))
            {
                noContext.Parameters.AddWithValue("branch_a", branchA);
                noContext.Parameters.AddWithValue("branch_b", branchB);
                Assert.Equal(0L, (long)(await noContext.ExecuteScalarAsync())!);
            }

            await using var transaction = await app.BeginTransactionAsync();
            await using (var setTenant = new NpgsqlCommand(
                "SELECT set_config('app.tenant_id', @tenant_id, true)", app, transaction))
            {
                setTenant.Parameters.AddWithValue("tenant_id", tenantA.ToString("D"));
                await setTenant.ExecuteScalarAsync();
            }

            await using (var ownRead = new NpgsqlCommand(
                "SELECT count(*) FROM public.branches WHERE id = @branch_id", app, transaction))
            {
                ownRead.Parameters.AddWithValue("branch_id", branchA);
                Assert.Equal(1L, (long)(await ownRead.ExecuteScalarAsync())!);
            }

            await using (var crossTenantRead = new NpgsqlCommand(
                "SELECT count(*) FROM public.branches WHERE id = @branch_id", app, transaction))
            {
                crossTenantRead.Parameters.AddWithValue("branch_id", branchB);
                Assert.Equal(0L, (long)(await crossTenantRead.ExecuteScalarAsync())!);
            }

            await using (var crossTenantUpdate = new NpgsqlCommand(
                "UPDATE public.branches SET name = 'Tampered' WHERE id = @branch_id", app, transaction))
            {
                crossTenantUpdate.Parameters.AddWithValue("branch_id", branchB);
                Assert.Equal(0, await crossTenantUpdate.ExecuteNonQueryAsync());
            }

            await using (var crossTenantInsert = new NpgsqlCommand("""
                INSERT INTO public.branches
                  (id, created_at, updated_at, version, tenant_id, name, code, time_zone_id, is_active)
                VALUES
                  (@id, now(), now(), 1, @tenant_id, 'Forbidden Branch', 'FORBIDDEN', 'UTC', true)
                """, app, transaction))
            {
                crossTenantInsert.Parameters.AddWithValue("id", Guid.NewGuid());
                crossTenantInsert.Parameters.AddWithValue("tenant_id", tenantB);
                var exception = await Assert.ThrowsAsync<PostgresException>(
                    () => crossTenantInsert.ExecuteNonQueryAsync());
                Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, exception.SqlState);
            }

            await transaction.RollbackAsync();
        }
        finally
        {
            await using var cleanup = new NpgsqlConnection(setupConnectionString);
            await cleanup.OpenAsync();
            await using var command = new NpgsqlCommand("""
                DELETE FROM public.branches WHERE id IN (@branch_a, @branch_b);
                DELETE FROM public.tenants WHERE id IN (@tenant_a, @tenant_b);
                """, cleanup);
            command.Parameters.AddWithValue("branch_a", branchA);
            command.Parameters.AddWithValue("branch_b", branchB);
            command.Parameters.AddWithValue("tenant_a", tenantA);
            command.Parameters.AddWithValue("tenant_b", tenantB);
            await command.ExecuteNonQueryAsync();
        }
    }

    [Fact]
    public async Task Compliance_evidence_is_tenant_isolated_and_insert_policy_rejects_cross_tenant_rows()
    {
        var appConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
        var setupConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        if (string.IsNullOrWhiteSpace(appConnectionString))
            return;
        Assert.False(string.IsNullOrWhiteSpace(setupConnectionString),
            "ConnectionStrings__TestSetup is required when PostgreSQL integration tests are enabled.");

        var tenantA = Guid.NewGuid();
        var tenantB = Guid.NewGuid();
        var branchA = Guid.NewGuid();
        var branchB = Guid.NewGuid();
        var employeeA = Guid.NewGuid();
        var employeeB = Guid.NewGuid();
        var userA = Guid.NewGuid();
        var userB = Guid.NewGuid();
        var evidenceA = Guid.NewGuid();
        var evidenceB = Guid.NewGuid();
        var controlId = Guid.Parse("04000000-0000-4000-8000-000000000001");
        const string digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

        try
        {
            await using (var setup = new NpgsqlConnection(setupConnectionString))
            {
                await setup.OpenAsync();
                await using var seed = new NpgsqlCommand("""
                    INSERT INTO tenants (id, created_at, updated_at, version, name, code, is_active)
                    VALUES
                      (@tenant_a, now(), now(), 1, 'Compliance RLS A', 'CRLSA' || left(@suffix, 8), true),
                      (@tenant_b, now(), now(), 1, 'Compliance RLS B', 'CRLSB' || left(@suffix, 8), true);

                    INSERT INTO branches (id, created_at, updated_at, version, tenant_id, name, code, time_zone_id, is_active)
                    VALUES
                      (@branch_a, now(), now(), 1, @tenant_a, 'Compliance Branch A', 'A', 'UTC', true),
                      (@branch_b, now(), now(), 1, @tenant_b, 'Compliance Branch B', 'B', 'UTC', true);

                    INSERT INTO employees
                      (id, created_at, updated_at, version, tenant_id, branch_id, employee_code, first_name, last_name, email, phone, status)
                    VALUES
                      (@employee_a, now(), now(), 1, @tenant_a, @branch_a, 'EMP-A', 'Compliance', 'A', 'compliance-a@example.test', '+910000000001', 'Active'),
                      (@employee_b, now(), now(), 1, @tenant_b, @branch_b, 'EMP-B', 'Compliance', 'B', 'compliance-b@example.test', '+910000000002', 'Active');

                    INSERT INTO users
                      (id, created_at, updated_at, version, tenant_id, employee_id, email, normalized_email,
                       password_hash, display_name, is_active, mfa_enabled, security_stamp)
                    VALUES
                      (@user_a, now(), now(), 1, @tenant_a, @employee_a, 'compliance-a@example.test', 'COMPLIANCE-A@EXAMPLE.TEST', 'test-hash', 'Compliance A', true, false, 'compliance-security-stamp-a'),
                      (@user_b, now(), now(), 1, @tenant_b, @employee_b, 'compliance-b@example.test', 'COMPLIANCE-B@EXAMPLE.TEST', 'test-hash', 'Compliance B', true, false, 'compliance-security-stamp-b');

                    INSERT INTO compliance_evidence
                      (id, created_at, updated_at, version, tenant_id, control_id, branch_id, uploaded_by_user_id,
                       file_name, content_type, size_bytes, sha256, storage_key, description, status)
                    VALUES
                      (@evidence_a, now(), now(), 1, @tenant_a, @control_id, @branch_a, @user_a,
                       'a.pdf', 'application/pdf', 10, @digest, 'rls-a.bin', 'Tenant A evidence', 'Submitted'),
                      (@evidence_b, now(), now(), 1, @tenant_b, @control_id, @branch_b, @user_b,
                       'b.pdf', 'application/pdf', 10, @digest, 'rls-b.bin', 'Tenant B evidence', 'Submitted');
                    """, setup);
                seed.Parameters.AddWithValue("tenant_a", tenantA);
                seed.Parameters.AddWithValue("tenant_b", tenantB);
                seed.Parameters.AddWithValue("branch_a", branchA);
                seed.Parameters.AddWithValue("branch_b", branchB);
                seed.Parameters.AddWithValue("employee_a", employeeA);
                seed.Parameters.AddWithValue("employee_b", employeeB);
                seed.Parameters.AddWithValue("user_a", userA);
                seed.Parameters.AddWithValue("user_b", userB);
                seed.Parameters.AddWithValue("evidence_a", evidenceA);
                seed.Parameters.AddWithValue("evidence_b", evidenceB);
                seed.Parameters.AddWithValue("control_id", controlId);
                seed.Parameters.AddWithValue("suffix", Guid.NewGuid().ToString("N"));
                seed.Parameters.AddWithValue("digest", digest);
                await seed.ExecuteNonQueryAsync();
            }

            await using var app = new NpgsqlConnection(appConnectionString);
            await app.OpenAsync();
            await using var transaction = await app.BeginTransactionAsync();
            await using (var setTenant = new NpgsqlCommand(
                "SELECT set_config('app.tenant_id', @tenant_id, true)", app, transaction))
            {
                setTenant.Parameters.AddWithValue("tenant_id", tenantA.ToString("D"));
                await setTenant.ExecuteScalarAsync();
            }

            await using (var ownRead = new NpgsqlCommand(
                "SELECT count(*) FROM public.compliance_evidence WHERE id = @id", app, transaction))
            {
                ownRead.Parameters.AddWithValue("id", evidenceA);
                Assert.Equal(1L, (long)(await ownRead.ExecuteScalarAsync())!);
            }

            await using (var crossTenantRead = new NpgsqlCommand(
                "SELECT count(*) FROM public.compliance_evidence WHERE id = @id", app, transaction))
            {
                crossTenantRead.Parameters.AddWithValue("id", evidenceB);
                Assert.Equal(0L, (long)(await crossTenantRead.ExecuteScalarAsync())!);
            }

            await using (var controlsRead = new NpgsqlCommand(
                "SELECT count(*) FROM public.compliance_controls WHERE code = 'AG-SEC-001'", app, transaction))
            {
                Assert.Equal(1L, (long)(await controlsRead.ExecuteScalarAsync())!);
            }

            await using (var crossTenantInsert = new NpgsqlCommand("""
                INSERT INTO public.compliance_evidence
                  (id, created_at, updated_at, version, tenant_id, control_id, branch_id, uploaded_by_user_id,
                   file_name, content_type, size_bytes, sha256, storage_key, description, status)
                VALUES
                  (@id, now(), now(), 1, @tenant_id, @control_id, @branch_id, @user_id,
                   'forbidden.pdf', 'application/pdf', 10, @digest, 'forbidden.bin', 'Cross tenant insert', 'Submitted')
                """, app, transaction))
            {
                crossTenantInsert.Parameters.AddWithValue("id", Guid.NewGuid());
                crossTenantInsert.Parameters.AddWithValue("tenant_id", tenantB);
                crossTenantInsert.Parameters.AddWithValue("control_id", controlId);
                crossTenantInsert.Parameters.AddWithValue("branch_id", branchB);
                crossTenantInsert.Parameters.AddWithValue("user_id", userB);
                crossTenantInsert.Parameters.AddWithValue("digest", digest);
                var exception = await Assert.ThrowsAsync<PostgresException>(
                    () => crossTenantInsert.ExecuteNonQueryAsync());
                Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, exception.SqlState);
            }

            await transaction.RollbackAsync();
        }
        finally
        {
            await using var cleanup = new NpgsqlConnection(setupConnectionString);
            await cleanup.OpenAsync();
            await using var command = new NpgsqlCommand("""
                DELETE FROM public.compliance_evidence WHERE id IN (@evidence_a, @evidence_b);
                DELETE FROM public.users WHERE id IN (@user_a, @user_b);
                DELETE FROM public.employees WHERE id IN (@employee_a, @employee_b);
                DELETE FROM public.branches WHERE id IN (@branch_a, @branch_b);
                DELETE FROM public.tenants WHERE id IN (@tenant_a, @tenant_b);
                """, cleanup);
            command.Parameters.AddWithValue("evidence_a", evidenceA);
            command.Parameters.AddWithValue("evidence_b", evidenceB);
            command.Parameters.AddWithValue("user_a", userA);
            command.Parameters.AddWithValue("user_b", userB);
            command.Parameters.AddWithValue("employee_a", employeeA);
            command.Parameters.AddWithValue("employee_b", employeeB);
            command.Parameters.AddWithValue("branch_a", branchA);
            command.Parameters.AddWithValue("branch_b", branchB);
            command.Parameters.AddWithValue("tenant_a", tenantA);
            command.Parameters.AddWithValue("tenant_b", tenantB);
            await command.ExecuteNonQueryAsync();
        }
    }

    [Fact]
    public async Task Platform_security_ledger_is_platform_readable_but_append_only()
    {
        var setupConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        var appConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
        var workerConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__NotificationWorker");
        var platformConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Platform");
        if (string.IsNullOrWhiteSpace(appConnectionString))
            return;
        Assert.False(string.IsNullOrWhiteSpace(setupConnectionString));
        Assert.False(string.IsNullOrWhiteSpace(workerConnectionString));
        Assert.False(string.IsNullOrWhiteSpace(platformConnectionString));

        var id = Guid.NewGuid();
        try
        {
            await using (var setup = new NpgsqlConnection(setupConnectionString))
            {
                await setup.OpenAsync();
                await using var insert = new NpgsqlCommand("""
                    INSERT INTO public.platform_security_events
                      (id, created_at, updated_at, version, event_type, outcome, severity, source, correlation_id, details_json)
                    VALUES
                      (@id, now(), now(), 1, 'integration_security_event', 'Success', 'Info', 'test', 'trace-test', '{"test":true}'::jsonb)
                    """, setup);
                insert.Parameters.AddWithValue("id", id);
                await insert.ExecuteNonQueryAsync();
            }

            await AssertTableAccessDenied(appConnectionString, "public.platform_security_events");
            await AssertTableAccessDenied(workerConnectionString!, "public.platform_security_events");

            await using (var platform = new NpgsqlConnection(platformConnectionString))
            {
                await platform.OpenAsync();
                await using (var read = new NpgsqlCommand(
                    "SELECT count(*) FROM public.platform_security_events WHERE id = @id", platform))
                {
                    read.Parameters.AddWithValue("id", id);
                    Assert.Equal(1L, (long)(await read.ExecuteScalarAsync())!);
                }

                await using (var update = new NpgsqlCommand(
                    "UPDATE public.platform_security_events SET severity = 'Critical' WHERE id = @id", platform))
                {
                    update.Parameters.AddWithValue("id", id);
                    var updateError = await Assert.ThrowsAsync<PostgresException>(() => update.ExecuteNonQueryAsync());
                    Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, updateError.SqlState);
                }

                await using (var delete = new NpgsqlCommand(
                    "DELETE FROM public.platform_security_events WHERE id = @id", platform))
                {
                    delete.Parameters.AddWithValue("id", id);
                    var deleteError = await Assert.ThrowsAsync<PostgresException>(() => delete.ExecuteNonQueryAsync());
                    Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, deleteError.SqlState);
                }
            }
        }
        finally
        {
            await using var cleanup = new NpgsqlConnection(setupConnectionString);
            await cleanup.OpenAsync();
            await using var delete = new NpgsqlCommand(
                "DELETE FROM public.platform_security_events WHERE id = @id", cleanup);
            delete.Parameters.AddWithValue("id", id);
            await delete.ExecuteNonQueryAsync();
        }
    }

    [Fact]
    public async Task Runtime_roles_cannot_access_tables_outside_their_granted_scope()
    {
        var appConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
        if (string.IsNullOrWhiteSpace(appConnectionString))
            return;

        var workerConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__NotificationWorker");
        var platformConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Platform");
        Assert.False(string.IsNullOrWhiteSpace(workerConnectionString));
        Assert.False(string.IsNullOrWhiteSpace(platformConnectionString));

        await AssertTableAccessDenied(appConnectionString, "public.platform_audit_entries");
        await AssertTableAccessDenied(appConnectionString, "public.billing_payments");
        await AssertTableAccessDenied(appConnectionString, "public.razorpay_payment_orders");
        await AssertTableAccessDenied(appConnectionString, "public.razorpay_webhook_events");
        await AssertTableAccessDenied(workerConnectionString!, "public.employees");
        await AssertTableAccessDenied(workerConnectionString!, "public.razorpay_webhook_events");
        await AssertTableAccessDenied(platformConnectionString!, "public.attendance_records");
    }


    [Fact]
    public async Task Tenant_and_user_session_contexts_do_not_leak_when_a_pooled_connection_is_reused()
    {
        var connectionString = Environment.GetEnvironmentVariable("ConnectionStrings__Default");
        if (string.IsNullOrWhiteSpace(connectionString))
            return;

        var pooled = new NpgsqlConnectionStringBuilder(connectionString)
        {
            Pooling = true,
            MinPoolSize = 0,
            MaxPoolSize = 1,
            ApplicationName = "AurqythGuard-TenantPoolIsolation-" + Guid.NewGuid().ToString("N")
        }.ConnectionString;

        try
        {
            var firstTenant = new TenantContext();
            var firstTenantId = Guid.NewGuid();
            var firstUserId = Guid.NewGuid();
            firstTenant.SetUser(firstUserId);
            var firstOptions = new DbContextOptionsBuilder<AppDbContext>()
                .UseNpgsql(pooled)
                .AddInterceptors(new TenantSessionInterceptor(firstTenant))
                .Options;

            await using (var firstScope = new AppDbContext(firstOptions))
            {
                await firstTenant.ApplyAsync(firstScope, firstTenantId, CancellationToken.None);
                var installedTenant = await firstScope.Database
                    .SqlQuery<string>($"SELECT current_setting('app.tenant_id', true) AS \"Value\"")
                    .SingleAsync();
                var installedUser = await firstScope.Database
                    .SqlQuery<string>($"SELECT current_setting('app.user_id', true) AS \"Value\"")
                    .SingleAsync();
                Assert.Equal(firstTenantId.ToString("D"), installedTenant);
                Assert.Equal(firstUserId.ToString("D"), installedUser);
            }

            // A fresh request scope has no tenant or user. On the next pool checkout,
            // the interceptor must overwrite both values left by the previous scope.
            var secondTenant = new TenantContext();
            var secondOptions = new DbContextOptionsBuilder<AppDbContext>()
                .UseNpgsql(pooled)
                .AddInterceptors(new TenantSessionInterceptor(secondTenant))
                .Options;

            await using var secondScope = new AppDbContext(secondOptions);
            var clearedTenant = await secondScope.Database
                .SqlQuery<string>($"SELECT current_setting('app.tenant_id', true) AS \"Value\"")
                .SingleAsync();
            var clearedUser = await secondScope.Database
                .SqlQuery<string>($"SELECT current_setting('app.user_id', true) AS \"Value\"")
                .SingleAsync();
            Assert.Equal(string.Empty, clearedTenant);
            Assert.Equal(string.Empty, clearedUser);
        }
        finally
        {
            await using var poolConnection = new NpgsqlConnection(pooled);
            NpgsqlConnection.ClearPool(poolConnection);
        }
    }

    [Fact]
    public async Task Runtime_database_roles_are_non_privileged_and_have_no_role_memberships()
    {
        var setupConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        if (string.IsNullOrWhiteSpace(setupConnectionString))
            return;

        await using var connection = new NpgsqlConnection(setupConnectionString);
        await connection.OpenAsync();

        await using var command = new NpgsqlCommand("""
            SELECT r.rolname, r.rolcanlogin, r.rolsuper, r.rolinherit,
                   r.rolcreatedb, r.rolcreaterole, r.rolbypassrls,
                   EXISTS (
                       SELECT 1 FROM pg_catalog.pg_auth_members m
                       WHERE m.member = r.oid
                   ) AS has_parent_role
            FROM pg_catalog.pg_roles r
            WHERE r.rolname IN (
                'aurqythguard_app',
                'aurqythguard_worker',
                'aurqythguard_platform'
            )
            ORDER BY r.rolname;
            """, connection);

        await using var reader = await command.ExecuteReaderAsync();
        var roles = new Dictionary<string, (bool CanLogin, bool Superuser, bool Inherit,
            bool CreateDb, bool CreateRole, bool BypassRls, bool HasParentRole)>();
        while (await reader.ReadAsync())
        {
            roles.Add(reader.GetString(0), (
                reader.GetBoolean(1), reader.GetBoolean(2), reader.GetBoolean(3),
                reader.GetBoolean(4), reader.GetBoolean(5), reader.GetBoolean(6),
                reader.GetBoolean(7)));
        }

        Assert.Equal(3, roles.Count);
        foreach (var roleName in new[] { "aurqythguard_app", "aurqythguard_worker", "aurqythguard_platform" })
        {
            Assert.True(roles.TryGetValue(roleName, out var role), $"Missing runtime role {roleName}.");
            Assert.True(role.CanLogin, $"{roleName} must be LOGIN.");
            Assert.False(role.Superuser, $"{roleName} must not be SUPERUSER.");
            Assert.False(role.Inherit, $"{roleName} must be NOINHERIT.");
            Assert.False(role.CreateDb, $"{roleName} must be NOCREATEDB.");
            Assert.False(role.CreateRole, $"{roleName} must be NOCREATEROLE.");
            Assert.False(role.BypassRls, $"{roleName} must be NOBYPASSRLS.");
            Assert.False(role.HasParentRole, $"{roleName} must not inherit membership in another role.");
        }
    }


    [Fact]
    public async Task Runtime_roles_have_no_unexpected_public_table_or_sequence_privileges()
    {
        var setupConnectionString = Environment.GetEnvironmentVariable("ConnectionStrings__TestSetup");
        if (string.IsNullOrWhiteSpace(setupConnectionString))
            return;

        await using var connection = new NpgsqlConnection(setupConnectionString);
        await connection.OpenAsync();

        await using (var command = new NpgsqlCommand("""
            SELECT role_name, relation_name
            FROM (
                SELECT roles.role_name, c.relname AS relation_name,
                       EXISTS (
                           SELECT 1
                           FROM pg_catalog.pg_attribute a
                           WHERE a.attrelid = c.oid
                             AND a.attname = 'tenant_id'
                             AND NOT a.attisdropped
                       ) AS is_tenant_table
                FROM (VALUES
                    ('aurqythguard_app'),
                    ('aurqythguard_worker'),
                    ('aurqythguard_platform')
                ) AS roles(role_name)
                CROSS JOIN pg_catalog.pg_class c
                JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
                WHERE n.nspname = 'public'
                  AND c.relkind IN ('r', 'p')
                  AND (
                      has_table_privilege(roles.role_name, c.oid, 'SELECT')
                      OR has_table_privilege(roles.role_name, c.oid, 'INSERT')
                      OR has_table_privilege(roles.role_name, c.oid, 'UPDATE')
                      OR has_table_privilege(roles.role_name, c.oid, 'DELETE')
                      OR has_table_privilege(roles.role_name, c.oid, 'TRUNCATE')
                      OR has_table_privilege(roles.role_name, c.oid, 'REFERENCES')
                      OR has_table_privilege(roles.role_name, c.oid, 'TRIGGER')
                  )
            ) privileges
            WHERE NOT (
                (role_name = 'aurqythguard_app' AND
                    (is_tenant_table OR relation_name IN (
                        'tenants', 'role_permissions', 'permissions', 'subscription_plans',
                        'platform_announcements', 'compliance_controls'
                    )))
                OR
                (role_name = 'aurqythguard_worker' AND
                    relation_name IN (
                        'notification_outbox',
                        'notification_delivery_receipts',
                        'notification_inbox',
                        'employee_documents'
                    ))
                OR
                (role_name = 'aurqythguard_platform' AND
                    relation_name IN (
                        'tenant_subscriptions', 'branches', 'employees', 'users',
                        'roles', 'employee_employment_events', 'user_roles',
                        'role_permissions', 'tenants', 'permissions',
                        'subscription_plans', 'platform_audit_entries', 'tenant_onboarding_applications',
                        'support_tickets', 'support_ticket_messages', 'billing_invoices', 'billing_payments', 'razorpay_payment_orders', 'razorpay_webhook_events',
                        'platform_announcements', 'platform_announcement_acknowledgements', 'platform_security_events',
                        'compliance_controls', 'compliance_evidence'
                    ))
            )
            ORDER BY role_name, relation_name;
            """, connection))
        {
            await using var reader = await command.ExecuteReaderAsync();
            var unexpected = new List<string>();
            while (await reader.ReadAsync())
                unexpected.Add($"{reader.GetString(0)}: public.{reader.GetString(1)}");

            Assert.True(unexpected.Count == 0,
                "Unexpected runtime-role table privileges: " + string.Join(", ", unexpected));
        }

        await using (var command = new NpgsqlCommand("""
            SELECT has_table_privilege('aurqythguard_worker', 'public.employee_documents', 'SELECT')
                       AND has_table_privilege('aurqythguard_worker', 'public.employee_documents', 'DELETE'),
                   has_table_privilege('aurqythguard_worker', 'public.employee_documents', 'INSERT')
                       OR has_table_privilege('aurqythguard_worker', 'public.employee_documents', 'UPDATE')
                       OR has_table_privilege('aurqythguard_worker', 'public.employee_documents', 'TRUNCATE')
                       OR has_table_privilege('aurqythguard_worker', 'public.employee_documents', 'REFERENCES')
                       OR has_table_privilege('aurqythguard_worker', 'public.employee_documents', 'TRIGGER');
            """, connection))
        {
            await using var reader = await command.ExecuteReaderAsync();
            Assert.True(await reader.ReadAsync());
            Assert.True(reader.GetBoolean(0), "Document retention worker requires SELECT and DELETE only.");
            Assert.False(reader.GetBoolean(1), "Document retention worker must not insert, update, truncate or alter document rows.");
        }

        await using (var command = new NpgsqlCommand("""
            SELECT r.rolname, s.relname
            FROM (VALUES
                ('aurqythguard_app'),
                ('aurqythguard_worker'),
                ('aurqythguard_platform')
            ) AS r(rolname)
            CROSS JOIN pg_catalog.pg_class s
            JOIN pg_catalog.pg_namespace n ON n.oid = s.relnamespace
            WHERE n.nspname = 'public'
              AND s.relkind = 'S'
              AND (
                  has_sequence_privilege(r.rolname, s.oid, 'USAGE')
                  OR has_sequence_privilege(r.rolname, s.oid, 'SELECT')
                  OR has_sequence_privilege(r.rolname, s.oid, 'UPDATE')
              );
            """, connection))
        {
            await using var reader = await command.ExecuteReaderAsync();
            var unexpected = new List<string>();
            while (await reader.ReadAsync())
                unexpected.Add($"{reader.GetString(0)}: public.{reader.GetString(1)}");

            Assert.Empty(unexpected);
        }
    }

    private static async Task AssertTableAccessDenied(string connectionString, string tableName)
    {
        await using var connection = new NpgsqlConnection(connectionString);
        await connection.OpenAsync();
        await using var command = new NpgsqlCommand($"SELECT * FROM {tableName} LIMIT 0", connection);
        var exception = await Assert.ThrowsAsync<PostgresException>(() => command.ExecuteNonQueryAsync());
        Assert.Equal(PostgresErrorCodes.InsufficientPrivilege, exception.SqlState);
    }
}
