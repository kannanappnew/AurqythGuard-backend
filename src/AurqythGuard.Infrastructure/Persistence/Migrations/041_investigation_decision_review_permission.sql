-- Grant a dedicated least-privilege capability for independent investigation decision review.
-- On a fresh database with no tenant rows yet, bootstrap creates the permission and
-- assigns it to the Owner role using the updated permission catalogue in the API.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM tenants) THEN
        INSERT INTO permissions (id, created_at, updated_at, version, code, description)
        VALUES
            (gen_random_uuid(), now(), now(), 1,
             'investigation.decisions.review',
             'Independently review investigation decision recommendations within authorized branches.')
        ON CONFLICT (code) DO NOTHING;

        INSERT INTO role_permissions (id, created_at, updated_at, version, role_id, permission_id)
        SELECT gen_random_uuid(), now(), now(), 1, role.id, permission.id
        FROM roles AS role
        JOIN permissions AS permission ON permission.code = 'investigation.decisions.review'
        WHERE role.normalized_name IN ('OWNER', 'COMPANY ADMIN', 'HR ADMIN')
        ON CONFLICT (role_id, permission_id) DO NOTHING;
    END IF;
END $$;
