using System.Security.Claims;
using System.Security.Cryptography;
using System.Text;
using AurqythGuard.Domain.Employees;
using AurqythGuard.Domain.Customers;
using AurqythGuard.Domain.Organization;
using AurqythGuard.Infrastructure.Persistence;
using Microsoft.EntityFrameworkCore;

namespace AurqythGuard.Api;

public sealed class TenantSubscriptionMiddleware(RequestDelegate next)
{
    public async Task InvokeAsync(HttpContext context, AppDbContext db, ITenantContext tenantContext)
    {
        if (context.User.Identity?.IsAuthenticated != true)
        {
            await next(context);
            return;
        }

        var tenantClaim = context.User.FindFirstValue("tenant_id");
        // Entra-authenticated platform administrators have no application tenant claim.
        if (tenantClaim is null)
        {
            await next(context);
            return;
        }

        if (!Guid.TryParse(tenantClaim, out var tenantId) || tenantId == Guid.Empty)
        {
            await Reject(context, StatusCodes.Status401Unauthorized, "invalid_tenant_claim",
                "The authenticated identity is invalid.");
            return;
        }

        // Employee/staff sessions are bound to a user security stamp. Customer
        // portal sessions are a separate principal type and must be checked against
        // the active customer record instead of being forced through the employee
        // user + security-stamp lookup.
        var isCustomerPortal = string.Equals(
            context.User.FindFirstValue("customer_portal"), "true", StringComparison.Ordinal);
        if (isCustomerPortal)
        {
            var customerIdClaim = context.User.FindFirstValue("customer_id");
            var subjectClaim = context.User.FindFirstValue(ClaimTypes.NameIdentifier)
                ?? context.User.FindFirstValue("sub");
            if (!Guid.TryParse(customerIdClaim, out var customerId) || customerId == Guid.Empty ||
                !Guid.TryParse(subjectClaim, out var subjectId) || subjectId != customerId)
            {
                await Reject(context, StatusCodes.Status401Unauthorized, "invalid_customer_session",
                    "The customer session is invalid. Sign in again.");
                return;
            }

            // Do not set app.user_id for a customer principal. User-scoped RLS and
            // notification ownership must remain distinct from customer identity.
            await tenantContext.ApplyAsync(db, tenantId, context.RequestAborted);
            var activeCustomer = await db.Customers.AsNoTracking().AnyAsync(
                customer => customer.Id == customerId &&
                            customer.TenantId == tenantId &&
                            customer.Status == CustomerStatus.Active,
                context.RequestAborted);
            if (!activeCustomer)
            {
                await Reject(context, StatusCodes.Status401Unauthorized, "customer_session_revoked",
                    "The customer account is inactive or no longer available.");
                return;
            }

            if (!IsCustomerPortalRequestAllowed(context))
            {
                await Reject(context, StatusCodes.Status403Forbidden, "customer_scope_forbidden",
                    "This customer session is not allowed to access the requested resource.");
                return;
            }
        }
        else
        {
            // The connection interceptor reapplies tenant and user context on every
            // connection open, allowing user-scoped RLS to constrain the data.
            var userIdClaim = context.User.FindFirstValue(ClaimTypes.NameIdentifier)
                ?? context.User.FindFirstValue("sub");
            var suppliedStamp = context.User.FindFirstValue("security_stamp");
            if (!Guid.TryParse(userIdClaim, out var userId) || string.IsNullOrWhiteSpace(suppliedStamp))
            {
                await Reject(context, StatusCodes.Status401Unauthorized, "invalid_session",
                    "The access token is no longer valid. Sign in again.");
                return;
            }

            tenantContext.SetUser(userId);
            await tenantContext.ApplyAsync(db, tenantId, context.RequestAborted);

            var currentStamp = await (
                from user in db.Users.AsNoTracking()
                join employee in db.Employees.AsNoTracking()
                    on new { user.TenantId, user.EmployeeId } equals new { employee.TenantId, EmployeeId = employee.Id }
                where user.Id == userId && user.TenantId == tenantId &&
                      user.IsActive && employee.Status == EmploymentStatus.Active
                select user.SecurityStamp)
                .FirstOrDefaultAsync(context.RequestAborted);

            var suppliedBytes = Encoding.UTF8.GetBytes(suppliedStamp);
            var currentBytes = currentStamp is null ? Array.Empty<byte>() : Encoding.UTF8.GetBytes(currentStamp);
            if (currentStamp is null || suppliedBytes.Length != currentBytes.Length ||
                !CryptographicOperations.FixedTimeEquals(suppliedBytes, currentBytes))
            {
                await Reject(context, StatusCodes.Status401Unauthorized, "session_revoked",
                    "The account or session has changed. Sign in again.");
                return;
            }
        }

        if (context.Request.Path.StartsWithSegments("/api/v1/identity/logout") ||
            context.Request.Path.StartsWithSegments("/api/v1/subscription/me") ||
            context.Request.Path.StartsWithSegments("/api/v1/billing/invoices") ||
            context.Request.Path.StartsWithSegments("/api/v1/billing/razorpay"))
        {
            await next(context);
            return;
        }

        var subscription = await db.TenantSubscriptions.AsNoTracking()
            .Where(x => x.TenantId == tenantId)
            .Select(x => new { x.Status, x.CurrentPeriodEndsAt, x.TrialEndsAt, x.GracePeriodEndsAt })
            .FirstOrDefaultAsync(context.RequestAborted);

        var now = DateTimeOffset.UtcNow;
        var allowed = subscription is not null && (subscription.Status switch
        {
            TenantSubscriptionStatus.Trial => subscription.TrialEndsAt is not null && subscription.TrialEndsAt > now,
            TenantSubscriptionStatus.Active => subscription.CurrentPeriodEndsAt > now,
            TenantSubscriptionStatus.PastDue => (subscription.GracePeriodEndsAt is { } grace && grace > subscription.CurrentPeriodEndsAt ? grace : subscription.CurrentPeriodEndsAt) > now,
            _ => false
        });

        if (!allowed)
        {
            var statusCode = subscription?.Status == TenantSubscriptionStatus.Suspended
                ? StatusCodes.Status403Forbidden
                : StatusCodes.Status402PaymentRequired;
            await Reject(context, statusCode,
                subscription is null ? "subscription_missing" : "subscription_inactive",
                subscription?.Status == TenantSubscriptionStatus.Suspended
                    ? "Tenant subscription suspended"
                    : "Active subscription required");
            return;
        }

        await next(context);
    }

    private static bool IsCustomerPortalRequestAllowed(HttpContext context)
    {
        var method = context.Request.Method;
        var path = context.Request.Path;

        if (HttpMethods.IsGet(method) && path == "/api/v1/identity/me")
            return true;

        // Customer portal pages (profile, visits, locations, summary and visit
        // confirmations) are registered below the customer route group.
        if (path.StartsWithSegments("/api/v1/customer"))
            return true;

        if (HttpMethods.IsPost(method) && path == "/api/v1/support/tickets")
            return true;

        if (HttpMethods.IsGet(method) && path == "/api/v1/support/tickets/me")
            return true;

        var segments = path.Value?.Split('/', StringSplitOptions.RemoveEmptyEntries) ?? [];
        if (segments.Length == 5 &&
            segments[0] == "api" && segments[1] == "v1" &&
            segments[2] == "support" && segments[3] == "tickets" &&
            Guid.TryParse(segments[4], out _) &&
            HttpMethods.IsGet(method))
            return true;

        if (segments.Length == 6 &&
            segments[0] == "api" && segments[1] == "v1" &&
            segments[2] == "support" && segments[3] == "tickets" &&
            Guid.TryParse(segments[4], out _) &&
            segments[5] == "messages" &&
            HttpMethods.IsPost(method))
            return true;

        return false;
    }

    private static async Task Reject(HttpContext context, int statusCode, string code, string title)
    {
        context.Response.StatusCode = statusCode;
        context.Response.ContentType = "application/problem+json";
        await context.Response.WriteAsJsonAsync(new
        {
            type = "https://httpstatuses.com/" + statusCode,
            title,
            status = statusCode,
            code,
            traceId = context.TraceIdentifier
        }, context.RequestAborted);
    }
}
