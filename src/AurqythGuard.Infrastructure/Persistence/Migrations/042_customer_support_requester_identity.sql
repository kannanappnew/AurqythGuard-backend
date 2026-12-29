-- Customer identities are stored separately from workforce users. Support
-- records must therefore identify exactly one requester/author principal type.
ALTER TABLE public.support_tickets
    ALTER COLUMN requester_user_id DROP NOT NULL;

ALTER TABLE public.support_tickets
    ADD COLUMN IF NOT EXISTS requester_customer_id uuid NULL
    REFERENCES public.customers(id) ON DELETE RESTRICT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_support_ticket_requester_identity'
          AND conrelid = 'public.support_tickets'::regclass
    ) THEN
        ALTER TABLE public.support_tickets
            ADD CONSTRAINT ck_support_ticket_requester_identity
            CHECK (num_nonnulls(requester_user_id, requester_customer_id) = 1);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS ix_support_tickets_tenant_customer_requester
    ON public.support_tickets (tenant_id, requester_customer_id, created_at DESC)
    WHERE requester_customer_id IS NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_support_ticket_customer_has_no_employee'
          AND conrelid = 'public.support_tickets'::regclass
    ) THEN
        ALTER TABLE public.support_tickets
            ADD CONSTRAINT ck_support_ticket_customer_has_no_employee
            CHECK (requester_customer_id IS NULL OR requester_employee_id IS NULL);
    END IF;
END $$;

ALTER TABLE public.support_ticket_messages
    ALTER COLUMN author_user_id DROP NOT NULL;

ALTER TABLE public.support_ticket_messages
    ADD COLUMN IF NOT EXISTS author_customer_id uuid NULL
    REFERENCES public.customers(id) ON DELETE RESTRICT;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_support_message_author_identity'
          AND conrelid = 'public.support_ticket_messages'::regclass
    ) THEN
        ALTER TABLE public.support_ticket_messages
            ADD CONSTRAINT ck_support_message_author_identity
            CHECK (num_nonnulls(author_user_id, author_customer_id) = 1);
    END IF;
END $$;

CREATE INDEX IF NOT EXISTS ix_support_messages_tenant_customer_author
    ON public.support_ticket_messages (tenant_id, author_customer_id, created_at DESC)
    WHERE author_customer_id IS NOT NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_support_message_customer_not_internal'
          AND conrelid = 'public.support_ticket_messages'::regclass
    ) THEN
        ALTER TABLE public.support_ticket_messages
            ADD CONSTRAINT ck_support_message_customer_not_internal
            CHECK (author_customer_id IS NULL OR NOT is_internal);
    END IF;
END $$;
