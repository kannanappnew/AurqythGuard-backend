-- 040: append-only, platform-only security telemetry for incident review.
CREATE TABLE IF NOT EXISTS public.platform_security_events (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL,
    tenant_id uuid NULL,
    user_id uuid NULL,
    event_type varchar(100) NOT NULL,
    outcome varchar(32) NOT NULL,
    client_type varchar(24) NOT NULL,
    user_agent varchar(512) NULL,
    correlation_id varchar(128) NULL,
    occurred_at timestamptz NOT NULL,
    CONSTRAINT ck_platform_security_event_client_type CHECK (client_type IN ('web','mobile','api','unknown'))
);

CREATE INDEX IF NOT EXISTS ix_platform_security_events_occurred
    ON public.platform_security_events(occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_platform_security_events_tenant_occurred
    ON public.platform_security_events(tenant_id, occurred_at DESC, id DESC);
CREATE INDEX IF NOT EXISTS ix_platform_security_events_type_outcome
    ON public.platform_security_events(event_type, outcome, occurred_at DESC);

ALTER TABLE public.platform_security_events ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS platform_security_events_read ON public.platform_security_events;
CREATE POLICY platform_security_events_read ON public.platform_security_events
    FOR SELECT TO aurqythguard_platform USING (true);

DROP POLICY IF EXISTS platform_security_events_insert ON public.platform_security_events;
CREATE POLICY platform_security_events_insert ON public.platform_security_events
    FOR INSERT TO aurqythguard_platform WITH CHECK (true);

GRANT SELECT, INSERT ON TABLE public.platform_security_events TO aurqythguard_platform;
REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
    ON TABLE public.platform_security_events FROM aurqythguard_platform, aurqythguard_app, aurqythguard_worker;
REVOKE ALL ON TABLE public.platform_security_events FROM aurqythguard_app, aurqythguard_worker;
