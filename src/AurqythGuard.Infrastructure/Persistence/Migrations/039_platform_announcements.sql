-- 039: platform-authored announcements with tenant-scoped visibility and acknowledgement.
CREATE TABLE IF NOT EXISTS public.platform_announcements (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL,
    target_tenant_id uuid NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    title varchar(160) NOT NULL,
    body varchar(5000) NOT NULL,
    severity varchar(16) NOT NULL CHECK (severity IN ('Info','Warning','Critical')),
    status varchar(16) NOT NULL CHECK (status IN ('Draft','Published','Archived')),
    published_at timestamptz NULL,
    expires_at timestamptz NULL,
    created_by_entra_object_id varchar(128) NOT NULL,
    CHECK (expires_at IS NULL OR published_at IS NULL OR expires_at > published_at),
    CHECK ((status = 'Draft' AND published_at IS NULL) OR (status IN ('Published','Archived') AND published_at IS NOT NULL))
);

CREATE INDEX IF NOT EXISTS ix_platform_announcements_status_published
    ON public.platform_announcements(status, published_at DESC, expires_at);
CREATE INDEX IF NOT EXISTS ix_platform_announcements_target_status
    ON public.platform_announcements(target_tenant_id, status, published_at DESC);

CREATE TABLE IF NOT EXISTS public.platform_announcement_acknowledgements (
    id uuid PRIMARY KEY,
    created_at timestamptz NOT NULL,
    updated_at timestamptz NOT NULL,
    version bigint NOT NULL,
    announcement_id uuid NOT NULL REFERENCES public.platform_announcements(id) ON DELETE RESTRICT,
    tenant_id uuid NOT NULL REFERENCES public.tenants(id) ON DELETE RESTRICT,
    user_id uuid NOT NULL REFERENCES public.users(id) ON DELETE RESTRICT,
    acknowledged_at timestamptz NOT NULL,
    CONSTRAINT ux_platform_announcement_ack_user UNIQUE(announcement_id, tenant_id, user_id)
);
CREATE INDEX IF NOT EXISTS ix_platform_announcement_ack_tenant_user
    ON public.platform_announcement_acknowledgements(tenant_id, user_id, acknowledged_at DESC);

ALTER TABLE public.platform_announcements ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.platform_announcement_acknowledgements ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS platform_announcements_platform_all ON public.platform_announcements;
CREATE POLICY platform_announcements_platform_all ON public.platform_announcements
    FOR ALL TO aurqythguard_platform USING (true) WITH CHECK (true);

DROP POLICY IF EXISTS platform_announcements_tenant_read ON public.platform_announcements;
CREATE POLICY platform_announcements_tenant_read ON public.platform_announcements
    FOR SELECT TO aurqythguard_app
    USING (
        status = 'Published'
        AND published_at IS NOT NULL
        AND published_at <= now()
        AND (expires_at IS NULL OR expires_at > now())
        AND (
            target_tenant_id IS NULL
            OR target_tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        )
    );

DROP POLICY IF EXISTS platform_announcement_ack_platform_read ON public.platform_announcement_acknowledgements;
CREATE POLICY platform_announcement_ack_platform_read ON public.platform_announcement_acknowledgements
    FOR SELECT TO aurqythguard_platform USING (true);

DROP POLICY IF EXISTS platform_announcement_ack_tenant_read ON public.platform_announcement_acknowledgements;
CREATE POLICY platform_announcement_ack_tenant_read ON public.platform_announcement_acknowledgements
    FOR SELECT TO aurqythguard_app
    USING (tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid AND user_id = NULLIF(current_setting('app.user_id', true), '')::uuid);

DROP POLICY IF EXISTS platform_announcement_ack_tenant_insert ON public.platform_announcement_acknowledgements;
CREATE POLICY platform_announcement_ack_tenant_insert ON public.platform_announcement_acknowledgements
    FOR INSERT TO aurqythguard_app
    WITH CHECK (
        tenant_id = NULLIF(current_setting('app.tenant_id', true), '')::uuid
        AND user_id = NULLIF(current_setting('app.user_id', true), '')::uuid
        AND EXISTS (SELECT 1 FROM public.platform_announcements a WHERE a.id = announcement_id)
    );

GRANT SELECT ON TABLE public.platform_announcements TO aurqythguard_app;
GRANT SELECT, INSERT, UPDATE ON TABLE public.platform_announcements TO aurqythguard_platform;
GRANT SELECT, INSERT ON TABLE public.platform_announcement_acknowledgements TO aurqythguard_app;
GRANT SELECT ON TABLE public.platform_announcement_acknowledgements TO aurqythguard_platform;
REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE public.platform_announcements, public.platform_announcement_acknowledgements
    FROM aurqythguard_app, aurqythguard_platform;
