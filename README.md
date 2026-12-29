# AurqythGuard Backend

ASP.NET Core API for AurqythGuard workforce operations. This repository is maintained independently from the Flutter client.

## Stack

- .NET 10 / ASP.NET Core Minimal API
- PostgreSQL 17, EF Core and Npgsql
- Domain / Application / Infrastructure / API projects
- JWT access tokens and hashed rotating refresh sessions
- PBKDF2-SHA256 password hashing, tenant-owner bootstrap, MFA and permission grants
- Attendance, QR, GPS geofence, schedules, offline batch sync and correction workflows
- Employee tasks, visits, leave, expenses, payroll records, employee documents and audit history
- Employee-scoped mobile self-service APIs for schedules, attendance exceptions, requests, CRM follow-ups, visit/expense evidence, privacy preferences, document acknowledgements and protected push-token registration
- Notification outbox and signed HTTPS webhook adapter

## Implemented API capabilities

The current API includes tenant bootstrap and identity/session workflows; employee and branch management; attendance events, offline sync, QR redemption, correction review and geofence alert governance; schedules and schedule exceptions; tasks, visits, leave, expenses, CRM campaigns and route/territory records; versioned salary structures, tax configuration, immutable payroll calculation snapshots and payslips; employee documents, templates, assignments and retention; device and push-token registration; notification inbox/preferences/outbox; reporting and CSV/XLSX exports; platform subscriptions, billing, announcements, security telemetry, compliance evidence and investigation governance.

The exact routes and access policies are documented in [docs/API_ENDPOINTS.md](docs/API_ENDPOINTS.md). Not every domain model or UI concept is a complete business workflow. In particular, payroll records do not constitute a statutory payroll engine, and a webhook adapter does not constitute configured push/email/SMS delivery.

## Known product and production gaps

The APIs provide real tenant-, branch- and employee-scoped workflows, but some product domains remain deliberately narrower than their navigation labels:

- Payroll calculation is a versioned, deterministic internal payroll workflow; it is not yet a jurisdiction-complete statutory payroll engine.
- CRM lead/campaign workflows and route/territory records do not amount to a full customer master, campaign execution/attribution engine or geospatial route optimizer.
- Investigation governance supports factual risk signals, findings, employee explanations, customer confirmations, appeals, verified evidence custody and independent HR decisions. It does not generate automated fraud scores, collusion conclusions or disciplinary actions.
- The compliance register is an internal control-evidence workflow, not an ISO/SOC certificate or independent audit opinion.
- Document acknowledgements are not qualified electronic signatures.
- Platform security telemetry is an authenticated review feed, not a SIEM, anomaly detector or automated incident-response service.
- Email possession verification is not legal identity verification. Push-token registration is not proof of FCM/APNs delivery.

Production release gates remain open:

1. Apply migrations 019–042 to each operator-managed database as the schema owner after the initial 001–018 schema; verify migration state, RLS, runtime grants, backup and restore. CI applies the full chain to a disposable PostgreSQL service, not to a customer database.
2. Complete remaining PostgreSQL race/concurrency coverage for the full MFA recovery, invitation, QR, attendance, onboarding, payroll and expense lifecycle matrix.
3. Configure Razorpay Test Mode credentials and webhook secret; execute and record captured, failed, duplicate, replayed and mismatched-order/amount/currency test transactions.
4. Configure a trusted notification receiver plus real FCM/APNs/email/SMS providers, credentials, delivery receipts and preference suppression. The in-repository webhook adapter alone does not deliver notifications to users.
5. Validate Azure Blob managed identity, private container permissions, ClamAV scanning and retention-worker behavior in the target environment. Compose and CI exercise the configuration shape, not the organisation's Azure tenant.
6. Configure production KMS/key protection, shared Data Protection key storage, TLS/proxy/CORS, monitoring, backup/restore drills, load tests and independent penetration testing.
7. Complete authenticated paired React/backend and Flutter/backend acceptance against an isolated migrated staging environment. Green component CI is not full cross-application runtime acceptance.
8. Complete iOS simulator build validation and physical-device push/permission checks. App Store signing and release distribution require operator-owned Apple credentials.

See [docs/ROADMAP.md](docs/ROADMAP.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) and [docs/EXTERNAL_PROVIDER_ACCEPTANCE.md](docs/EXTERNAL_PROVIDER_ACCEPTANCE.md). The repository must not be described as production-ready until the environment-specific gates are evidenced and signed off.

## Local development

1. Install the .NET 10 SDK and Docker.
2. Copy `.env.example` to `.env` and replace all placeholders with unique secrets. Never commit `.env`.
3. Start PostgreSQL with `docker compose up -d`.
4. Apply the ordered SQL migrations and provision the three least-privilege runtime roles exactly as described in [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md).
5. Run:

```bash
dotnet restore AurqythGuard.sln
dotnet build AurqythGuard.sln -c Release
dotnet test AurqythGuard.sln -c Release
dotnet run --project src/AurqythGuard.Api
```

The schema is maintained as ordered SQL migration files, not an automatically tracked EF migration runner. Fresh-volume initialization applies migrations 001–018; migrations 019–042 and upgrades to existing databases require a deliberate schema-owner procedure, backup and migration-state verification.

## Notification delivery

The default sender is a logging adapter and does not deliver end-user push, email or SMS. The webhook adapter requires a trusted receiver that verifies HMAC signatures, handles provider credentials, deduplicates idempotency keys and reports delivery outcomes. Store all provider credentials in a secret manager, never in source control.

## Mobile application boundary

The Flutter employee/manager client is maintained separately in [AurqythGuard-Flutter](https://github.com/kannanappnew/AurqythGuard-Flutter). Its current mainline includes the employee and manager workflows, encrypted offline attendance outbox, permission-gated manager routes and location-consent enforcement. Android analysis/tests/debug build are validated in CI; iOS simulator execution and authenticated paired staging acceptance remain release gates.


Customer portal support uses a distinct customer identity reference in support tickets and replies. Migration 042 adds the customer requester/author columns while preserving all legacy user-owned staff and employee tickets. The customer can only see and reply to its own ticket; the API derives its branch from the active customer record and rejects a conflicting branch supplied by the browser.
