-- 040: platform security telemetry, tenant compliance evidence and governed investigation records.
-- No authentication secrets, raw credentials, access tokens or raw IP addresses are stored here.

CREATE TABLE IF NOT EXISTS public.platform_security_events (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    event_type varchar(80) NOT NULL,
    outcome varchar(16) NOT NULL CHECK (outcome IN ('Success','Denied','Failure')),
    severity varchar(16) NOT NULL CHECK (severity IN ('Info','Warning','Critical')),
    source varchar(40) NOT NULL,
    tenant_id uuid NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    user_id uuid NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    entra_tenant_id varchar(128) NULL,
    entra_object_id varchar(128) NULL,
    correlation_id varchar(128) NULL,
    details_json jsonb NULL
);
CREATE INDEX IF NOT EXISTS ix_platform_security_events_created_type
    ON public.platform_security_events(created_at DESC, event_type);
CREATE INDEX IF NOT EXISTS ix_platform_security_events_tenant_created
    ON public.platform_security_events(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_platform_security_events_identity_created
    ON public.platform_security_events(entra_tenant_id, entra_object_id, created_at DESC);

ALTER TABLE public.platform_security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_security_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS platform_security_events_platform_all ON public.platform_security_events;
CREATE POLICY platform_security_events_platform_all ON public.platform_security_events
    FOR ALL TO aurqythguard_platform USING (true) WITH CHECK (true);
GRANT SELECT, INSERT ON TABLE public.platform_security_events TO aurqythguard_platform;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE public.platform_security_events
    FROM aurqythguard_app, aurqythguard_worker, aurqythguard_platform;

CREATE TABLE IF NOT EXISTS public.compliance_controls (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    code varchar(64) NOT NULL UNIQUE,
    framework varchar(80) NOT NULL,
    title varchar(200) NOT NULL,
    description varchar(2000) NOT NULL,
    owner varchar(80) NOT NULL,
    is_active boolean NOT NULL DEFAULT true
);
ALTER TABLE public.compliance_controls ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.compliance_controls FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS compliance_controls_platform_all ON public.compliance_controls;
CREATE POLICY compliance_controls_platform_all ON public.compliance_controls
    FOR ALL TO aurqythguard_platform USING (true) WITH CHECK (true);
DROP POLICY IF EXISTS compliance_controls_tenant_read ON public.compliance_controls;
CREATE POLICY compliance_controls_tenant_read ON public.compliance_controls
    FOR SELECT TO aurqythguard_app USING (is_active = true);
GRANT SELECT ON TABLE public.compliance_controls TO aurqythguard_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.compliance_controls TO aurqythguard_platform;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE public.compliance_controls
    FROM aurqythguard_app, aurqythguard_worker, aurqythguard_platform;

INSERT INTO public.compliance_controls
    (id, created_at, updated_at, version, code, framework, title, description, owner, is_active)
VALUES
    ('04000000-0000-4000-8000-000000000001', now(), now(), 1, 'AG-SEC-001', 'AurqythGuard Internal', 'Identity and access review', 'Retain evidence of privileged identity reviews, role approvals and access removal.', 'Security', true),
    ('04000000-0000-4000-8000-000000000002', now(), now(), 1, 'AG-SEC-002', 'AurqythGuard Internal', 'Authentication and MFA protection', 'Retain evidence of MFA policy, session review and authentication incident handling.', 'Security', true),
    ('04000000-0000-4000-8000-000000000003', now(), now(), 1, 'AG-OPS-001', 'AurqythGuard Internal', 'Incident response readiness', 'Retain incident response procedures, exercise records and corrective actions.', 'Operations', true),
    ('04000000-0000-4000-8000-000000000004', now(), now(), 1, 'AG-DATA-001', 'AurqythGuard Internal', 'Data retention and disposal', 'Retain approved data retention schedules, disposal records and exception approvals.', 'Data Protection', true),
    ('04000000-0000-4000-8000-000000000005', now(), now(), 1, 'AG-BCP-001', 'AurqythGuard Internal', 'Backup and recovery validation', 'Retain backup monitoring, restore test results and recovery approvals.', 'Infrastructure', true),
    ('04000000-0000-4000-8000-000000000006', now(), now(), 1, 'AG-DOC-001', 'AurqythGuard Internal', 'Document governance', 'Retain approved document templates, controlled versions and acknowledgement evidence.', 'Compliance', true)
ON CONFLICT (code) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.compliance_evidence (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    control_id uuid NOT NULL REFERENCES public.compliance_controls(id) ON DELETE RESTRICT,
    branch_id uuid NULL REFERENCES public.branches(id) ON DELETE RESTRICT,
    uploaded_by_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    file_name varchar(240) NOT NULL,
    content_type varchar(80) NOT NULL CHECK (content_type IN ('application/pdf','image/png','image/jpeg')),
    size_bytes bigint NOT NULL CHECK (size_bytes > 0 AND size_bytes <= 26214400),
    sha256 varchar(64) NOT NULL CHECK (sha256 ~ '^[A-Fa-f0-9]{64}$'),
    storage_key varchar(128) NOT NULL,
    description varchar(2000) NOT NULL,
    status varchar(16) NOT NULL CHECK (status IN ('Submitted','Accepted','Rejected')),
    reviewed_by_entra_object_id varchar(128) NULL,
    reviewed_at timestamptz NULL,
    review_note varchar(2000) NULL,
    CHECK ((status = 'Submitted' AND reviewed_at IS NULL AND reviewed_by_entra_object_id IS NULL AND review_note IS NULL)
        OR (status IN ('Accepted','Rejected') AND reviewed_at IS NOT NULL AND reviewed_by_entra_object_id IS NOT NULL AND review_note IS NOT NULL))
);
CREATE INDEX IF NOT EXISTS ix_compliance_evidence_tenant_created
    ON public.compliance_evidence(tenant_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_compliance_evidence_tenant_control_status
    ON public.compliance_evidence(tenant_id, control_id, status);
CREATE INDEX IF NOT EXISTS ix_compliance_evidence_status_created
    ON public.compliance_evidence(status, created_at DESC);

ALTER TABLE public.compliance_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.compliance_evidence FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS compliance_evidence_tenant_read ON public.compliance_evidence;
CREATE POLICY compliance_evidence_tenant_read ON public.compliance_evidence
    FOR SELECT TO aurqythguard_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS compliance_evidence_tenant_insert ON public.compliance_evidence;
CREATE POLICY compliance_evidence_tenant_insert ON public.compliance_evidence
    FOR INSERT TO aurqythguard_app
    WITH CHECK (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid);
DROP POLICY IF EXISTS compliance_evidence_platform_all ON public.compliance_evidence;
CREATE POLICY compliance_evidence_platform_all ON public.compliance_evidence
    FOR ALL TO aurqythguard_platform USING (true) WITH CHECK (true);
GRANT SELECT, INSERT ON TABLE public.compliance_evidence TO aurqythguard_app;
GRANT SELECT, UPDATE ON TABLE public.compliance_evidence TO aurqythguard_platform;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE public.compliance_evidence
    FROM aurqythguard_app, aurqythguard_worker, aurqythguard_platform;

-- New evidence uploads carry a SHA-256 digest. Historical uploads are retained and explicitly
-- labelled LegacyUnverified until a verified re-upload is supplied; their stored files are not
-- silently represented as cryptographically verified.
ALTER TABLE public.support_investigation_entries
    ADD COLUMN IF NOT EXISTS subject_employee_id uuid NULL REFERENCES public.employees(id) ON DELETE RESTRICT;
CREATE INDEX IF NOT EXISTS ix_investigation_entries_subject
    ON public.support_investigation_entries(tenant_id, investigation_id, subject_employee_id);

CREATE TABLE IF NOT EXISTS public.investigation_evidence_records (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    investigation_id uuid NOT NULL REFERENCES public.support_investigations(id) ON DELETE RESTRICT,
    branch_id uuid NOT NULL REFERENCES public.branches(id) ON DELETE RESTRICT,
    entry_id uuid NOT NULL UNIQUE REFERENCES public.support_investigation_entries(id) ON DELETE RESTRICT,
    uploaded_by_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    storage_key varchar(128) NOT NULL,
    file_name varchar(240) NOT NULL,
    content_type varchar(80) NOT NULL CHECK (content_type IN ('application/pdf','image/png','image/jpeg')),
    size_bytes bigint NOT NULL DEFAULT 0 CHECK (size_bytes >= 0 AND size_bytes <= 26214400),
    sha256 varchar(64) NULL CHECK (sha256 IS NULL OR sha256 ~ '^[A-Fa-f0-9]{64}$'),
    integrity_status varchar(24) NOT NULL CHECK (integrity_status IN ('Verified','LegacyUnverified')),
    CHECK ((integrity_status = 'Verified' AND sha256 IS NOT NULL AND size_bytes > 0)
        OR (integrity_status = 'LegacyUnverified' AND sha256 IS NULL))
);
CREATE INDEX IF NOT EXISTS ix_investigation_evidence_case_created
    ON public.investigation_evidence_records(tenant_id, investigation_id, created_at DESC);

INSERT INTO public.investigation_evidence_records
    (id, created_at, updated_at, version, tenant_id, investigation_id, branch_id, entry_id,
     uploaded_by_user_id, storage_key, file_name, content_type, size_bytes, sha256, integrity_status)
SELECT
    gen_random_uuid(), entry.created_at, entry.updated_at, 1, entry.tenant_id, entry.investigation_id,
    investigation.branch_id, entry.id, entry.author_user_id,
    substr(split_part(entry.evidence_reference, '|', 1), length('storage://') + 1),
    left(convert_from(decode(split_part(entry.evidence_reference, '|', 3), 'base64'), 'UTF8'), 240),
    split_part(entry.evidence_reference, '|', 2), 0, NULL, 'LegacyUnverified'
FROM public.support_investigation_entries entry
JOIN public.support_investigations investigation
    ON investigation.id = entry.investigation_id AND investigation.tenant_id = entry.tenant_id
WHERE entry.entry_type = 'Evidence'
  AND entry.evidence_reference LIKE 'storage://%.bin|%|%'
ON CONFLICT (entry_id) DO NOTHING;

CREATE TABLE IF NOT EXISTS public.investigation_evidence_custody (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    investigation_id uuid NOT NULL REFERENCES public.support_investigations(id) ON DELETE RESTRICT,
    entry_id uuid NOT NULL REFERENCES public.support_investigation_entries(id) ON DELETE RESTRICT,
    actor_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    event_type varchar(32) NOT NULL CHECK (event_type IN ('Uploaded','Downloaded','IntegrityMismatch','LegacyUnverifiedDownload')),
    correlation_id varchar(128) NULL
);
CREATE INDEX IF NOT EXISTS ix_investigation_evidence_custody_case_entry
    ON public.investigation_evidence_custody(tenant_id, investigation_id, entry_id, created_at);
INSERT INTO public.investigation_evidence_custody
    (id, created_at, updated_at, version, tenant_id, investigation_id, entry_id, actor_user_id, event_type)
SELECT gen_random_uuid(), entry.created_at, entry.created_at, 1, entry.tenant_id,
       entry.investigation_id, entry.id, entry.author_user_id, 'Uploaded'
FROM public.support_investigation_entries entry
WHERE entry.entry_type = 'Evidence'
  AND EXISTS (SELECT 1 FROM public.investigation_evidence_records record WHERE record.entry_id = entry.id)
  AND NOT EXISTS (SELECT 1 FROM public.investigation_evidence_custody custody WHERE custody.entry_id = entry.id);

CREATE TABLE IF NOT EXISTS public.investigation_decisions (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    investigation_id uuid NOT NULL REFERENCES public.support_investigations(id) ON DELETE RESTRICT,
    branch_id uuid NOT NULL REFERENCES public.branches(id) ON DELETE RESTRICT,
    finding_entry_id uuid NOT NULL REFERENCES public.support_investigation_entries(id) ON DELETE RESTRICT,
    employee_id uuid NOT NULL REFERENCES public.employees(id) ON DELETE RESTRICT,
    recommended_by_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    recommendation varchar(24) NOT NULL CHECK (recommendation IN ('NoAction','Coaching','WrittenWarning','FurtherReview')),
    rationale varchar(3000) NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_investigation_decisions_case_created
    ON public.investigation_decisions(tenant_id, investigation_id, created_at DESC);
CREATE INDEX IF NOT EXISTS ix_investigation_decisions_employee_created
    ON public.investigation_decisions(tenant_id, employee_id, created_at DESC);

CREATE TABLE IF NOT EXISTS public.investigation_decision_reviews (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL DEFAULT 1,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    investigation_decision_id uuid NOT NULL UNIQUE REFERENCES public.investigation_decisions(id) ON DELETE RESTRICT,
    reviewer_user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    decision varchar(16) NOT NULL CHECK (decision IN ('Accepted','Rejected')),
    note varchar(2000) NOT NULL,
    reviewed_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_investigation_decision_reviews_tenant_reviewed
    ON public.investigation_decision_reviews(tenant_id, reviewed_at DESC);

DO $$
DECLARE table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'investigation_evidence_records','investigation_evidence_custody',
        'investigation_decisions','investigation_decision_reviews'
    ]
    LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE public.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_select_app ON public.%I', table_name);
        EXECUTE format('CREATE POLICY tenant_select_app ON public.%I FOR SELECT TO aurqythguard_app USING (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', table_name);
        EXECUTE format('DROP POLICY IF EXISTS tenant_insert_app ON public.%I', table_name);
        EXECUTE format('CREATE POLICY tenant_insert_app ON public.%I FOR INSERT TO aurqythguard_app WITH CHECK (tenant_id = NULLIF(current_setting(''app.tenant_id'', true), '''')::uuid)', table_name);
    END LOOP;
END $$;

GRANT SELECT, INSERT ON TABLE public.investigation_evidence_records,
    public.investigation_evidence_custody, public.investigation_decisions,
    public.investigation_decision_reviews TO aurqythguard_app;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE
    public.investigation_evidence_records, public.investigation_evidence_custody,
    public.investigation_decisions, public.investigation_decision_reviews
    FROM aurqythguard_app, aurqythguard_worker, aurqythguard_platform;
