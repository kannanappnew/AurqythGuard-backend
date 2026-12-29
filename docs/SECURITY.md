# Security baseline and current controls

## Authentication provider separation
- Company Owner, Company Admin, HR Admin and FieldGuard Super Admin accounts authenticate only through Microsoft Entra ID. The backend rejects password login for these roles even if a legacy password hash exists.
- Field Manager, Regional Manager, Finance Manager, Auditor, Field Employee and Customer accounts use tenant-code/email/password authentication with optional MFA. They cannot use the Entra exchange endpoint.
- Entra access tokens are validated against the configured single Entra tenant and API application audience. The API maps the validated `oid` + `tid` pair to a pre-linked internal user; email claims are never used for automatic account linking.
- Entra identity mappings are created during privileged tenant onboarding only after the operator supplies the intended directory tenant/object IDs. The mapping is unique across users and immutable through the application; email claims are never used for automatic linking.
- The API issues its own short-lived AurqythGuard access token and HttpOnly refresh cookie after successful Entra authentication. All application authorization continues to use tenant-scoped database roles and permissions, not directory role claims.

## Implemented controls
- JWT bearer access tokens with issuer, audience, signing-key and lifetime validation. Production startup fails if JWT, bootstrap, database, CORS or persistent key-path configuration is missing.
- Refresh tokens are stored as SHA-256 hashes. Rotation replaces the old token; replay detection revokes active sessions for that user. Password reset revokes active sessions. Authenticated users can inspect their own recent session metadata and atomically revoke one or all refresh sessions; the API never returns raw tokens or hashes.
- Passwords use versioned PBKDF2-HMAC-SHA256 hashes with random salts and fixed-time verification. Five failed password/MFA attempts lock the account for 15 minutes; login and recovery endpoints are rate-limited.
- TOTP MFA enrollment uses a Data Protection-protected secret, RFC 6238 SHA-1 verification, one-time hashed recovery codes, MFA challenge at login and explicit disable/rotation workflows.
- First-tenant bootstrap requires a server-side enrollment secret, fixed-time comparison, PostgreSQL transaction advisory lock, rate limiting and permanent closure after a tenant exists.
- Invitations and password-reset tokens are high entropy, stored only as hashes, expire and can be consumed once. Reset revokes sessions. Account-existence responses are generic.
- Platform-wide tenant and subscription administration requires a validated Entra API token and an explicit server-side allowlist of administrator object IDs; all platform mutations write a separate platform audit trail.
- Tenant API requests with a tenant claim are gated by subscription status and period/grace dates. Branch and active-employee creation checks the subscribed plan's limits.
- Permission claims are resolved from tenant role/permission joins. Workforce and document queries scope by the authenticated tenant; employee self-service endpoints scope by employee ID.
- Attendance idempotency uses a tenant/employee unique key. QR challenge tokens are high entropy and only token hashes are stored.
- GPS attendance requires coordinates and accuracy; configured branch geofences are checked. Location is requested only for explicit attendance actions.
- Sensitive visit, expense, payroll and document mutations write audit entries. Audit history is tenant-scoped and paginated.
- Employee documents are size-limited to 25 MB, allowlisted to PDF/PNG/JPEG, checked against file signatures, stored under opaque keys and downloaded only after tenant/branch/employee authorization. Upload and download actions are audited.
- Notification delivery uses HTTPS webhook, HMAC-SHA256 signatures and a stable idempotency key. Outbox claims use PostgreSQL SKIP LOCKED and recover stale processing leases. User preferences are stored in a JSONB field; the isolated worker receives only the specific preference columns and cannot read password or MFA columns.
- CORS uses an explicit HTTPS origin allowlist in production; HSTS and HTTPS redirection are enabled outside development. Forwarded headers are accepted only from configured proxy IPs.\n- Geofence breach alert policies are branch-scoped and disabled by default. Alert generation stores no raw GPS coordinates, uses a database uniqueness constraint for cooldown deduplication, and requires an authorized human acknowledgement/resolution with audit history.

## Remaining security work before production
- MFA TOTP secrets rely on a persisted Data Protection key ring; configure encryption at rest/KMS and shared key storage for multiple replicas.
- The generic notification webhook requires a trusted receiver that verifies signatures and handles FCM/APNs/email/SMS provider credentials, delivery receipts and privacy-safe payload rendering.
- Local document storage is single-node only. Multi-node production needs private object storage, malware scanning, retention/deletion policy and encrypted backups.
- PostgreSQL row-level security is enabled by ordered migrations 019–021 for tenant tables and the isolated notification worker; migrations 022–041 add RLS/role policies for onboarding, platform support/billing, Razorpay, employee-mobile data, payroll structures/tax configuration and notification preference worker access. CI applies these migrations and verifies runtime-role grants and employee-mobile policies. `PostgresTenantIsolationTests` exercises fail-closed tenant reads, cross-tenant update/insert denial, pooled-session cleanup and least-privilege table access. Apply the migrations to each real database as the schema owner before starting the API; CI validation does not migrate an operator-managed database.
- Audit writes cover key workflows but must be expanded to every privileged mutation, identity/security event and administrative read where policy requires.
- Database changes are maintained as ordered SQL migration files (001–042), not as an automatically tracked EF migration runner. Fresh-volume initialization applies 001–018; migrations 019–042 must be applied in order by the schema owner. Existing databases need a backup, explicit migration-state verification and a tested forward/rollback procedure before production upgrades.
- Configure a real TLS reverse proxy, trusted proxy IPs, secret manager, encrypted backups, observability, restore drills, load testing and penetration testing.
- Validate concurrency for QR redemption, invitation acceptance, password reset consumption and expense/payroll transitions with PostgreSQL race tests.

Never store plaintext passwords, raw refresh tokens, raw reset/invitation tokens, MFA recovery codes, signing keys, enrollment secrets or provider credentials in source control or application logs.


## Billing data isolation (migration 024)

- `billing_invoices` is readable by the tenant API only under the current `app.tenant_id` RLS predicate. Tenant API credentials cannot create, update, void, or delete invoices.
- `billing_invoices` and `billing_payments` are accessible to the separately credentialed platform role under explicit platform RLS policies. The platform role has no DELETE, TRUNCATE, REFERENCES, or TRIGGER privileges on either table.
- `billing_payments` is not accessible to tenant API or notification worker roles. Provider payment references and failure details are not exposed in tenant invoice responses.
- Invoice issuance requires a caller-supplied idempotency key; only its SHA-256 digest is persisted. A duplicate request returns the original invoice, and a key reused for another tenant/subscription is rejected.
- Razorpay checkout is implemented through tenant-scoped order creation, server-side checkout-signature verification, a provider API fetch that requires captured status and exact order/amount/currency matches, and a signed, deduplicated webhook inbox. Only reconciled captured payments update invoice balances. Provider credentials and a real Test Mode transaction/webhook validation are still operator prerequisites; browser callbacks alone are never proof of payment.


## Public onboarding security (migration 022)

- Public plan listing uses the `public-plans` fixed-window policy (10 requests/minute per remote IP); application submission and Entra owner verification use the `auth` fixed-window policy (10 requests/minute per remote IP). Owner verification additionally requires a validated Entra API token with the `access_as_user` scope and a matching owner email. Platform review and tenant provisioning require the separately allowlisted platform-admin policy.
- Application submissions require an idempotency key; only its SHA-256 digest is persisted. Owner identity is bound to the verified Entra `tid` + `oid`, not automatically linked from an email claim.

## Razorpay payment security (migration 025)

- Razorpay API key ID, API key secret and webhook secret are supplied only through server environment/secret manager (`Razorpay__KeyId`, `Razorpay__KeySecret`, `Razorpay__WebhookSecret`). Secret values must never enter frontend build variables, source control or logs.
- Checkout signatures are verified server-side against the Razorpay order ID stored by AurqythGuard, not an order ID trusted from the browser. The API then fetches the payment from Razorpay and requires captured status, exact order ID, amount and currency before updating balances.
- Webhook signatures are validated with HMAC-SHA256 against the exact raw request bytes and a constant-time comparison. Event IDs and payload digests prevent duplicate or altered replays.
- Razorpay order and webhook inbox tables are accessible only to `aurqythguard_platform`; tenant and worker database roles cannot read or write them. Payment attempt rows are likewise platform-only.
- Payment capture is serialized per provider order and checked against the invoice's current outstanding amount. Browser callbacks alone never mark an invoice paid.
- Use HTTPS and configure Razorpay's webhook endpoint in Test mode before Live mode. Configure the webhook secret independently of the API key secret and rotate it deliberately with retry behavior in mind. The repository does not contain merchant credentials, and a live provider transaction has not been asserted by CI.


## Investigation lifecycle controls
- Risk signals are explicit, factual records created by authorized reviewers; the platform does not infer a fraud score or make automated disciplinary decisions.
- Employee explanation requests are visible and answerable only by the employee recorded on the request. Customer confirmations are visible and answerable only by the recorded customer.
- Appeals must reference a finding from the same investigation and are reviewed with a recorded decision and note.
- All records are tenant-scoped with PostgreSQL row-level security. Manager actions require branch scope and are audited; employee/customer responses are actor-owned.


## Platform security telemetry and compliance evidence (migration 040)

- Password-login and Entra-login success/denial events, MFA denial, logout and session revocation are written to a platform-only security ledger with source, outcome, severity, tenant/user identifiers where known and a correlation identifier.
- Security event payloads are deliberately allow-listed and privacy-minimised. Passwords, refresh tokens, MFA/recovery codes, email addresses and raw client IP addresses must never be added to event details.
- `/platform/security/events` and `/platform/security/summary` are restricted to the Entra platform-admin policy. Tenant API and notification-worker roles receive no security-event access.
- Compliance controls are a seeded internal register. Tenant evidence is malware-scanned before storage, SHA-256 hashed and tenant/branch scoped. The tenant API can submit and read evidence but cannot change review status or delete evidence. Platform admins can review each submission once with a mandatory rationale.
- The compliance register is not a certificate issuer, auditor attestation or proof of ISO/SOC/other regulatory certification. Framework mapping, evidence sufficiency and external independent assessment remain separate processes.

## Investigation evidence custody and decisions (migration 040)

- New evidence is privately stored only after file-size, media-type, file-signature and configured malware-scanner checks. SHA-256 digest and file size are persisted separately from the investigation text entry.
- Each upload/download appends a custody event. Downloads verify the current bytes against the stored digest using fixed-time comparison; tampered or truncated evidence is blocked and logged as an integrity mismatch.
- Pre-existing evidence is explicitly migrated as `LegacyUnverified`; no digest is fabricated or inferred from stored metadata. Re-upload is needed to establish a verified digest.
- A finding must identify the tenant/branch-matched employee it concerns. A recommendation must reference that same employee-linked finding.
- A separate HR reviewer must accept or reject the recommendation with a reason. The reviewer cannot be the recommender; a unique database constraint prevents multiple reviews. An investigation cannot close while any recommendation remains unreviewed.
- Recommendations are human-reviewed governance records. They do not automatically terminate employment, impose discipline or calculate an automated fraud score.


### Authentication and MFA event coverage

The platform security ledger records the authentication events instrumented in the API:

- Password login success/denial, including failed password verification, MFA verification denial, provider-policy denial and locked-account denial.
- Customer and employee refresh-token rotation, refresh denials and inactive/reused-token family revocation.
- Entra login success/denial, including claim validation, identity binding, user lookup and provider-policy failures.
- MFA enrollment started, successful MFA enablement, invalid enrollment verification, MFA disable success/denial and recovery-code regeneration success/denial.
- Password-reset token resolution/validation failures and successful reset completion, including the number of sessions revoked.
- Logout and explicit single/all-session revocation.

The event payload is limited to stage labels, bounded counts and the correlation identifier. MFA codes, recovery codes, reset tokens, passwords, raw IPs, user email addresses and session token values are not stored. This telemetry is a reviewable security event feed, not a SIEM, anomaly detector or automatic incident response service.


## Independent investigation decision review permission

- Independent recommendation review uses the dedicated `investigation.decisions.review` permission; it is separate from `hr.manage` and does not grant payroll, employee lifecycle or general investigation access.
- Migration 041 grants the permission to existing tenant Owner, Company Admin and HR Admin roles. Fresh tenant bootstrap and approved tenant onboarding both include it on the Owner role; administrators should assign it to a designated reviewer role/user only where separation of duties is appropriate.
- The pending queue and HR evidence download are restricted to the user's tenant and authorized branches. The recommendation author is excluded. Evidence download remains SHA-256 verified and appends a custody event.


## Current release-control boundary (migrations 038–042)

- Migration 038 adds document retention deadlines and the narrowly scoped retention-worker policy. The API supports the retention execution workflow; target Azure lifecycle, malware-scanner and deletion acceptance still require real environment tests.
- Migration 039 adds platform announcement lifecycle and tenant/user acknowledgement isolation. Platform publishing is separate from tenant read/acknowledgement permissions.
- Migration 040 adds the platform security event ledger, internal compliance evidence register, investigation evidence hashes/custody events, employee-linked findings and one-time independent decision reviews. Legacy evidence is explicitly marked `LegacyUnverified`; historical digests are never fabricated.
- Migration 041 grants the dedicated `investigation.decisions.review` permission. Pending decision listing and evidence download are tenant/branch scoped, exclude self-review and do not grant general `support.investigate`.
- The backend CI on the current main commit applies migrations 001–042, verifies applicable RLS and grants, builds Release, runs the complete test suite, verifies PostgreSQL backup/restore and validates the production container/Compose configuration. These results are disposable-CI evidence, not a migration or security attestation for an operator-managed database.
- Azure Blob uses `DefaultAzureCredential` and a configured HTTPS Blob service URI; do not provision or document a storage-account connection string as the production authentication mechanism.
- External FCM/APNs/email/SMS delivery, Razorpay Test Mode, KMS/key protection, production SIEM export, independent penetration testing and live tenant/branch integration acceptance remain separate gates.

The security event feed, internal compliance register and investigation governance features are control surfaces. None of them independently establishes external certification, statutory compliance, a qualified electronic signature or an automated fraud determination.


## Customer-owned support principal isolation (migration 042)

- Support tickets store exactly one requester identity: `requester_user_id` for an employee/staff user or `requester_customer_id` for a customer. Support messages similarly store exactly one author identity. Database CHECK constraints enforce this invariant, and foreign keys reference the matching `users` or `customers` record.
- A customer-created ticket branch is derived from the active customer record in the same tenant. A branch ID supplied by the browser is accepted only when it equals that derived branch. Customer-created requests do not pass through the workforce branch-access resolver because customers have no employee identity; the customer's own branch binding is the scope boundary.
- Customers can list only their tickets, read their own ticket and public conversation, and add non-internal replies. They cannot read the staff queue or use assignment, internal notes, state management or investigation actions.
- Staff retain the existing `support.read`, `support.manage` and `support.investigate` permission boundaries. Legacy staff/employee tickets and messages remain user-owned and valid after the migration.
- Customer messages are not assigned a synthetic user ID. The platform currently does not send an in-app notification to a customer when staff replies; that requires a customer-specific notification channel and is not implied by this ticket workflow.


## Customer portal session validation

Customer portal JWTs are a distinct principal type. The tenant subscription middleware validates the signed `customer_id` against the token subject and requires an active customer row within the same `tenant_id`. It does not require or fabricate a workforce `security_stamp`, and it does not populate the workforce `app.user_id` RLS setting. Tenant subscription state is still enforced for customer requests. `CurrentActor.UserId` is null for customer portal principals; customer endpoints must use `CustomerId` and must not treat a customer identifier as a workforce user identifier.
