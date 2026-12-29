# External provider and production acceptance

This runbook separates repository/CI validation from acceptance that requires organisation-owned credentials, infrastructure and real provider responses. Never replace a real provider with a fabricated success response.

## Backend configuration and target evidence

| Integration | Current implementation/configuration | Acceptance evidence required |
|---|---|---|
| Microsoft Entra | `Entra__TenantId`, `Entra__ApiClientId`, exact platform-admin object ID allowlist | Validate issuer, audience, tenant and immutable `tid` + `oid` identity binding. Verify an authenticated but non-allowlisted user cannot access platform administration. |
| Azure Blob | `Documents__Provider=azure`, HTTPS `Documents__Azure__ServiceUri`, `Documents__Azure__Container`; API uses `DefaultAzureCredential` | Provision the private container first. Verify the API workload managed identity has only container-scoped Blob Data Contributor; upload/download/delete a benign document; verify no public access and that unrelated containers cannot be enumerated. Do not use a storage-account connection string. |
| ClamAV | `Documents__MalwareScan__Host`, `Documents__MalwareScan__Port`; Compose supplies an internal ClamAV service | In non-production, submit EICAR and verify HTTP 422 with no blob/metadata persisted. Stop the scanner and verify HTTP 503 with no persistence. Confirm signature database update monitoring. |
| Document retention | `Documents__RetentionDays` (1–3650) and retention worker | Soft-delete a test document; verify it is unavailable before expiry, then advance a test deadline and verify the worker deletes both blob and metadata. Test retry after worker interruption. |
| Notification receiver | `Notifications__WebhookUrl`, `Notifications__WebhookSecret` (32+ random bytes) | Verify HMAC-SHA256 over exact raw request bytes in `X-Aurqyth-Signature`; durably deduplicate `Idempotency-Key`; return 2xx only after durable acceptance; test 429/5xx/timeout retries and terminal delivery receipt states. |
| Razorpay Test Mode | `Razorpay__KeyId`, `Razorpay__KeySecret`, `Razorpay__WebhookSecret` in server-only secret storage | Execute captured, failed, duplicate, replayed and order/amount/currency mismatch scenarios. Reconcile invoice state only from a verified captured payment and signed webhook. The current provider flow is INR-only. |
| PostgreSQL | Separate tenant API, notification-worker and platform runtime roles | Apply migrations 019–042 as schema owner after schema 001–018. Verify exact migration ledger/state, RLS, SECURITY DEFINER privileges, runtime grants, backup and restore. Never run schema migration with runtime credentials. |

The notification receiver is provider-neutral. It must own FCM/APNs/email/SMS credentials in a secret manager and must not log raw notification payloads, tokens or credentials. A 2xx response means durable acceptance, not merely that the request reached the receiver.

## Flutter platform acceptance

- Android `google-services.json` must match the organisation-owned Firebase project and the production application ID.
- iOS `GoogleService-Info.plist`, APNs authentication key/team ID and bundle ID must match the organisation-owned Firebase project and iOS app.
- Verify push-token registration, rotation, revocation, invalid-token handling, notification preference suppression and delivery receipts on physical devices.
- The Flutter mainline Android analysis/tests/debug build is green. The current iOS simulator CI job must complete before iOS compilation is accepted. Simulator compilation does not validate APNs delivery, Apple signing or App Store/TestFlight distribution.
- Do not commit provider credentials, service-account JSON files, signing certificates, keystores or provisioning profiles.

## Staging and deployment validation

1. Provision an isolated staging host/container platform, PostgreSQL database, private Azure Blob container, ClamAV service, TLS reverse proxy, secret manager and monitoring.
2. Inject staging-only environment variables and credentials. Keep database, JWT, Entra, Azure, notification and Razorpay secrets out of Git and client build variables.
3. Run `docker compose config --quiet` against the actual staging environment file; verify the API is bound behind the private network and TLS proxy.
4. Apply migrations 019–042 as schema owner after 001–018; record the exact database migration state and verify RLS/grants before starting the API.
5. Deploy the pinned API image digest. Configure the React client with the approved staging API URL and configure Flutter using `--dart-define=API_BASE_URL=...`.
6. Bootstrap a dedicated test tenant and create separate tenant, branch, employee, manager, HR reviewer, customer and platform-admin fixtures. Do not reuse production identities or data.
7. Run authenticated React/backend and Flutter/backend workflows, including tenant/branch isolation, token rotation, QR single-use, offline attendance replay, GPS consent revocation, schedule-exception review, investigation self-review denial, evidence integrity, customer ticket branch binding and requester-only conversation access, payroll publication, report export and notification inbox state.
8. Run EICAR/clean-file tests, Azure upload/download/retention tests, Razorpay Test Mode transaction/webhook cases, notification retry/delivery tests and mobile push tests.
9. Verify logs, security events, alerts, backup/restore, retention-worker metrics and recovery procedures. Record evidence and obtain release approval before production.

## Current boundary

GitHub CI on the current backend mainline applies migrations 001–042 to disposable PostgreSQL, verifies RLS/grants and notification-worker isolation, runs the Release build and complete test suite, checks backup/restore, builds the production container and validates Compose. Frontend mainline CI passes typecheck, unit tests, production build, container smoke test and onboarding browser E2E. Flutter mainline CI passes analysis, unit/widget tests and Android debug build.

Those checks do not prove that the organisation's Entra tenant, Azure managed identity, ClamAV service, notification receiver, Firebase/APNs credentials, Razorpay merchant account, DNS/TLS, production host or live staging database are configured correctly. These remain environment-specific acceptance gates and must be supported by provider responses, authenticated workflow results and retained test evidence.
