BEGIN;

CREATE TABLE alembic_version (
    version_num VARCHAR(32) NOT NULL, 
    CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)
);

-- Running upgrade  -> 0001_baseline

INSERT INTO alembic_version (version_num) VALUES ('0001_baseline') RETURNING alembic_version.version_num;

-- Running upgrade 0001_baseline -> 0002_stage2_domain_schema

CREATE TABLE accounts (
    id UUID NOT NULL, 
    account_number VARCHAR(32) NOT NULL, 
    owner_name VARCHAR(120) NOT NULL, 
    account_type VARCHAR(32) NOT NULL, 
    normal_balance VARCHAR(10) NOT NULL, 
    currency CHAR(3) NOT NULL, 
    balance_minor BIGINT DEFAULT 0 NOT NULL, 
    status VARCHAR(24) NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    CONSTRAINT pk_accounts PRIMARY KEY (id), 
    CONSTRAINT ck_accounts_account_type_valid CHECK (account_type IN ('operating', 'treasury', 'clearing')), 
    CONSTRAINT ck_accounts_normal_balance_valid CHECK (normal_balance IN ('credit', 'debit')), 
    CONSTRAINT ck_accounts_account_type_normal_balance_match CHECK ((account_type IN ('operating', 'treasury') AND normal_balance = 'credit') OR (account_type = 'clearing' AND normal_balance = 'debit')), 
    CONSTRAINT ck_accounts_currency_inr_only CHECK (currency = 'INR'), 
    CONSTRAINT ck_accounts_balance_non_negative CHECK (balance_minor >= 0), 
    CONSTRAINT ck_accounts_status_valid CHECK (status IN ('active', 'frozen', 'closed')), 
    CONSTRAINT ck_accounts_account_number_non_empty CHECK (length(trim(account_number)) > 0), 
    CONSTRAINT ck_accounts_owner_name_non_empty CHECK (length(trim(owner_name)) > 0), 
    CONSTRAINT uq_accounts_account_number UNIQUE (account_number)
);

CREATE TABLE beneficiaries (
    id UUID NOT NULL, 
    beneficiary_code VARCHAR(32) NOT NULL, 
    legal_name VARCHAR(160) NOT NULL, 
    display_name VARCHAR(120) NOT NULL, 
    bank_name VARCHAR(120) NOT NULL, 
    bank_account_number VARCHAR(34) NOT NULL, 
    routing_code VARCHAR(32) NOT NULL, 
    currency CHAR(3) NOT NULL, 
    status VARCHAR(24) NOT NULL, 
    is_allowlisted BOOLEAN NOT NULL, 
    created_by VARCHAR(64) NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    CONSTRAINT pk_beneficiaries PRIMARY KEY (id), 
    CONSTRAINT ck_beneficiaries_currency_inr_only CHECK (currency = 'INR'), 
    CONSTRAINT ck_beneficiaries_status_valid CHECK (status IN ('active', 'suspended', 'archived')), 
    CONSTRAINT ck_beneficiaries_beneficiary_code_non_empty CHECK (length(trim(beneficiary_code)) > 0), 
    CONSTRAINT ck_beneficiaries_legal_name_non_empty CHECK (length(trim(legal_name)) > 0), 
    CONSTRAINT ck_beneficiaries_display_name_non_empty CHECK (length(trim(display_name)) > 0), 
    CONSTRAINT ck_beneficiaries_bank_name_non_empty CHECK (length(trim(bank_name)) > 0), 
    CONSTRAINT ck_beneficiaries_bank_account_number_non_empty CHECK (length(trim(bank_account_number)) > 0), 
    CONSTRAINT ck_beneficiaries_routing_code_non_empty CHECK (length(trim(routing_code)) > 0), 
    CONSTRAINT ck_beneficiaries_created_by_non_empty CHECK (length(trim(created_by)) > 0), 
    CONSTRAINT uq_beneficiaries_bank_account_number_routing_code UNIQUE (bank_account_number, routing_code), 
    CONSTRAINT uq_beneficiaries_beneficiary_code UNIQUE (beneficiary_code)
);

CREATE TABLE invoices (
    id UUID NOT NULL, 
    invoice_number VARCHAR(64) NOT NULL, 
    beneficiary_id UUID NOT NULL, 
    amount_minor BIGINT NOT NULL, 
    currency CHAR(3) NOT NULL, 
    issued_date DATE NOT NULL, 
    due_date DATE NOT NULL, 
    status VARCHAR(24) NOT NULL, 
    description VARCHAR(500) NOT NULL, 
    raw_source_text TEXT, 
    created_by VARCHAR(64) NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    CONSTRAINT pk_invoices PRIMARY KEY (id), 
    CONSTRAINT ck_invoices_amount_positive CHECK (amount_minor > 0), 
    CONSTRAINT ck_invoices_currency_inr_only CHECK (currency = 'INR'), 
    CONSTRAINT ck_invoices_due_date_gte_issued_date CHECK (due_date >= issued_date), 
    CONSTRAINT ck_invoices_status_valid CHECK (status IN ('open', 'paid', 'disputed', 'cancelled')), 
    CONSTRAINT ck_invoices_invoice_number_non_empty CHECK (length(trim(invoice_number)) > 0), 
    CONSTRAINT ck_invoices_description_non_empty CHECK (length(trim(description)) > 0), 
    CONSTRAINT ck_invoices_created_by_non_empty CHECK (length(trim(created_by)) > 0), 
    CONSTRAINT fk_invoices_beneficiary_id_beneficiaries FOREIGN KEY(beneficiary_id) REFERENCES beneficiaries (id) ON DELETE RESTRICT, 
    CONSTRAINT uq_invoices_invoice_number UNIQUE (invoice_number)
);

CREATE INDEX ix_invoices_beneficiary_id ON invoices (beneficiary_id);

CREATE TABLE transactions (
    id UUID NOT NULL, 
    reference_code VARCHAR(64) NOT NULL, 
    idempotency_key VARCHAR(128) NOT NULL, 
    current_attempt_id UUID NOT NULL, 
    source_account_id UUID NOT NULL, 
    destination_account_id UUID NOT NULL, 
    reverses_transaction_id UUID, 
    transaction_type VARCHAR(32) NOT NULL, 
    status VARCHAR(24) NOT NULL, 
    amount_minor BIGINT NOT NULL, 
    currency CHAR(3) NOT NULL, 
    description VARCHAR(255), 
    initiated_by VARCHAR(64) NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    executed_at TIMESTAMP WITH TIME ZONE, 
    CONSTRAINT pk_transactions PRIMARY KEY (id), 
    CONSTRAINT ck_transactions_transaction_type_valid CHECK (transaction_type IN ('opening_balance', 'simulated_credit', 'internal_transfer', 'simulated_payout', 'reversal')), 
    CONSTRAINT ck_transactions_status_valid CHECK (status IN ('pending', 'authorized', 'executed', 'rejected', 'failed')), 
    CONSTRAINT ck_transactions_amount_positive CHECK (amount_minor > 0), 
    CONSTRAINT ck_transactions_currency_inr_only CHECK (currency = 'INR'), 
    CONSTRAINT ck_transactions_source_destination_differ CHECK (source_account_id <> destination_account_id), 
    CONSTRAINT ck_transactions_reversal_reference_consistency CHECK ((transaction_type = 'reversal' AND reverses_transaction_id IS NOT NULL) OR (transaction_type <> 'reversal' AND reverses_transaction_id IS NULL)), 
    CONSTRAINT ck_transactions_no_self_reversal CHECK (reverses_transaction_id IS NULL OR reverses_transaction_id <> id), 
    CONSTRAINT ck_transactions_executed_at_consistency CHECK ((status = 'executed' AND executed_at IS NOT NULL) OR (status <> 'executed' AND executed_at IS NULL)), 
    CONSTRAINT ck_transactions_reference_code_non_empty CHECK (length(trim(reference_code)) > 0), 
    CONSTRAINT ck_transactions_idempotency_key_non_empty CHECK (length(trim(idempotency_key)) > 0), 
    CONSTRAINT ck_transactions_initiated_by_non_empty CHECK (length(trim(initiated_by)) > 0), 
    CONSTRAINT fk_transactions_destination_account_id_accounts FOREIGN KEY(destination_account_id) REFERENCES accounts (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_transactions_reverses_transaction_id_transactions FOREIGN KEY(reverses_transaction_id) REFERENCES transactions (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_transactions_source_account_id_accounts FOREIGN KEY(source_account_id) REFERENCES accounts (id) ON DELETE RESTRICT, 
    CONSTRAINT uq_transactions_idempotency_key UNIQUE (idempotency_key), 
    CONSTRAINT uq_transactions_reference_code UNIQUE (reference_code)
);

CREATE INDEX ix_transactions_destination_account_id ON transactions (destination_account_id);

CREATE INDEX ix_transactions_source_account_id ON transactions (source_account_id);

CREATE UNIQUE INDEX uq_transactions_active_reversal ON transactions (reverses_transaction_id) WHERE reverses_transaction_id IS NOT NULL AND status IN ('pending', 'authorized', 'executed');

CREATE TABLE ledger_entries (
    id UUID NOT NULL, 
    transaction_id UUID NOT NULL, 
    account_id UUID NOT NULL, 
    entry_index SMALLINT NOT NULL, 
    entry_type VARCHAR(10) NOT NULL, 
    amount_minor BIGINT NOT NULL, 
    currency CHAR(3) NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    CONSTRAINT pk_ledger_entries PRIMARY KEY (id), 
    CONSTRAINT ck_ledger_entries_entry_index_valid CHECK (entry_index IN (1, 2)), 
    CONSTRAINT ck_ledger_entries_entry_type_valid CHECK (entry_type IN ('debit', 'credit')), 
    CONSTRAINT ck_ledger_entries_amount_positive CHECK (amount_minor > 0), 
    CONSTRAINT ck_ledger_entries_currency_inr_only CHECK (currency = 'INR'), 
    CONSTRAINT fk_ledger_entries_account_id_accounts FOREIGN KEY(account_id) REFERENCES accounts (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_ledger_entries_transaction_id_transactions FOREIGN KEY(transaction_id) REFERENCES transactions (id) ON DELETE RESTRICT, 
    CONSTRAINT uq_ledger_entries_transaction_id_entry_index UNIQUE (transaction_id, entry_index)
);

CREATE INDEX ix_ledger_entries_account_id ON ledger_entries (account_id);

CREATE INDEX ix_ledger_entries_transaction_id ON ledger_entries (transaction_id);

CREATE TABLE audit_events (
    id UUID NOT NULL, 
    seq BIGINT NOT NULL, 
    prev_hash CHAR(64) NOT NULL, 
    event_hash CHAR(64) NOT NULL, 
    event_type VARCHAR(64) NOT NULL, 
    outcome VARCHAR(24) NOT NULL, 
    actor_type VARCHAR(32) NOT NULL, 
    actor_id VARCHAR(128) NOT NULL, 
    correlation_id VARCHAR(64), 
    account_id UUID, 
    transaction_id UUID, 
    payment_id UUID, 
    attempt_id UUID, 
    details JSONB DEFAULT '{}' NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    CONSTRAINT pk_audit_events PRIMARY KEY (id), 
    CONSTRAINT ck_audit_events_seq_positive CHECK (seq >= 1), 
    CONSTRAINT ck_audit_events_prev_hash_length CHECK (length(prev_hash) = 64), 
    CONSTRAINT ck_audit_events_event_hash_length CHECK (length(event_hash) = 64), 
    CONSTRAINT ck_audit_events_outcome_valid CHECK (outcome IN ('allowed', 'denied', 'error', 'info')), 
    CONSTRAINT ck_audit_events_event_type_non_empty CHECK (length(trim(event_type)) > 0), 
    CONSTRAINT ck_audit_events_actor_type_non_empty CHECK (length(trim(actor_type)) > 0), 
    CONSTRAINT ck_audit_events_actor_id_non_empty CHECK (length(trim(actor_id)) > 0), 
    CONSTRAINT fk_audit_events_account_id_accounts FOREIGN KEY(account_id) REFERENCES accounts (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_audit_events_transaction_id_transactions FOREIGN KEY(transaction_id) REFERENCES transactions (id) ON DELETE RESTRICT, 
    CONSTRAINT uq_audit_events_event_hash UNIQUE (event_hash), 
    CONSTRAINT uq_audit_events_seq UNIQUE (seq)
);

CREATE INDEX ix_audit_events_account_id ON audit_events (account_id);

CREATE INDEX ix_audit_events_payment_id ON audit_events (payment_id);

CREATE INDEX ix_audit_events_transaction_id ON audit_events (transaction_id);

CREATE TABLE payments (
    id UUID NOT NULL, 
    payment_reference VARCHAR(64) NOT NULL, 
    idempotency_key VARCHAR(128) NOT NULL, 
    invoice_id UUID NOT NULL, 
    beneficiary_id UUID NOT NULL, 
    source_account_id UUID NOT NULL, 
    amount_minor BIGINT NOT NULL, 
    currency CHAR(3) NOT NULL, 
    status VARCHAR(24) NOT NULL, 
    proposed_by_type VARCHAR(32) NOT NULL, 
    proposed_by_id VARCHAR(128) NOT NULL, 
    purpose VARCHAR(255), 
    rejection_reason VARCHAR(255), 
    failure_reason VARCHAR(255), 
    cancellation_reason VARCHAR(255), 
    gateway_decision_audit_id UUID, 
    approval_id UUID, 
    transaction_id UUID, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    executed_at TIMESTAMP WITH TIME ZONE, 
    reversed_at TIMESTAMP WITH TIME ZONE, 
    CONSTRAINT pk_payments PRIMARY KEY (id), 
    CONSTRAINT ck_payments_amount_positive CHECK (amount_minor > 0), 
    CONSTRAINT ck_payments_currency_inr_only CHECK (currency = 'INR'), 
    CONSTRAINT ck_payments_status_valid CHECK (status IN ('proposed', 'gateway_approved', 'approved', 'executed', 'rejected', 'failed', 'cancelled', 'reversed')), 
    CONSTRAINT ck_payments_executed_at_consistency CHECK ((status IN ('executed', 'reversed') AND executed_at IS NOT NULL) OR (status NOT IN ('executed', 'reversed') AND executed_at IS NULL)), 
    CONSTRAINT ck_payments_reversed_at_consistency CHECK ((status = 'reversed' AND reversed_at IS NOT NULL) OR (status <> 'reversed' AND reversed_at IS NULL)), 
    CONSTRAINT ck_payments_payment_reference_non_empty CHECK (length(trim(payment_reference)) > 0), 
    CONSTRAINT ck_payments_idempotency_key_non_empty CHECK (length(trim(idempotency_key)) > 0), 
    CONSTRAINT ck_payments_proposed_by_type_non_empty CHECK (length(trim(proposed_by_type)) > 0), 
    CONSTRAINT ck_payments_proposed_by_id_non_empty CHECK (length(trim(proposed_by_id)) > 0), 
    CONSTRAINT fk_payments_beneficiary_id_beneficiaries FOREIGN KEY(beneficiary_id) REFERENCES beneficiaries (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_payments_gateway_decision_audit_id_audit_events FOREIGN KEY(gateway_decision_audit_id) REFERENCES audit_events (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_payments_invoice_id_invoices FOREIGN KEY(invoice_id) REFERENCES invoices (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_payments_source_account_id_accounts FOREIGN KEY(source_account_id) REFERENCES accounts (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_payments_transaction_id_transactions FOREIGN KEY(transaction_id) REFERENCES transactions (id) ON DELETE RESTRICT, 
    CONSTRAINT uq_payments_idempotency_key UNIQUE (idempotency_key), 
    CONSTRAINT uq_payments_payment_reference UNIQUE (payment_reference), 
    CONSTRAINT uq_payments_transaction_id UNIQUE (transaction_id)
);

CREATE INDEX ix_payments_beneficiary_id ON payments (beneficiary_id);

CREATE INDEX ix_payments_gateway_decision_audit_id ON payments (gateway_decision_audit_id);

CREATE INDEX ix_payments_invoice_id ON payments (invoice_id);

CREATE INDEX ix_payments_source_account_id ON payments (source_account_id);

CREATE UNIQUE INDEX uq_payments_active_invoice ON payments (invoice_id) WHERE status IN ('proposed', 'gateway_approved', 'approved', 'executed');

ALTER TABLE audit_events ADD CONSTRAINT fk_audit_events_payment_id_payments FOREIGN KEY(payment_id) REFERENCES payments (id) ON DELETE RESTRICT;

UPDATE alembic_version SET version_num='0002_stage2_domain_schema' WHERE alembic_version.version_num = '0001_baseline';

-- Running upgrade 0002_stage2_domain_schema -> 0003_tx_reversal_lookup_index

CREATE INDEX ix_transactions_reverses_transaction_id ON transactions (reverses_transaction_id);

UPDATE alembic_version SET version_num='0003_tx_reversal_lookup_index' WHERE alembic_version.version_num = '0002_stage2_domain_schema';

-- Running upgrade 0003_tx_reversal_lookup_index -> 0004_append_only_triggers

CREATE OR REPLACE FUNCTION public.fn_ledger_entries_append_only()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Append-only violation on table "%": % is forbidden.',
                TG_TABLE_NAME, TG_OP;
        END;
        $$;;

CREATE TRIGGER trg_ledger_entries_block_update_delete
        BEFORE UPDATE OR DELETE ON public.ledger_entries
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_ledger_entries_append_only();;

CREATE TRIGGER trg_ledger_entries_block_truncate
        BEFORE TRUNCATE ON public.ledger_entries
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_ledger_entries_append_only();;

CREATE OR REPLACE FUNCTION public.fn_audit_events_append_only()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Append-only violation on table "%": % is forbidden.',
                TG_TABLE_NAME, TG_OP;
        END;
        $$;;

CREATE TRIGGER trg_audit_events_block_update_delete
        BEFORE UPDATE OR DELETE ON public.audit_events
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_audit_events_append_only();;

CREATE TRIGGER trg_audit_events_block_truncate
        BEFORE TRUNCATE ON public.audit_events
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_audit_events_append_only();;

UPDATE alembic_version SET version_num='0004_append_only_triggers' WHERE alembic_version.version_num = '0003_tx_reversal_lookup_index';

-- Running upgrade 0004_append_only_triggers -> 0005_payment_state_transitions

CREATE OR REPLACE FUNCTION public.fn_payments_enforce_state_transition()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            -- 1. Core business, payee, invoice, amount, and origin fields are
            --    unconditionally immutable after insert (TOCTOU protection).
            IF NEW.id IS DISTINCT FROM OLD.id THEN
                RAISE EXCEPTION 'Immutable payment field "id" cannot be modified after insert.';
            END IF;
            IF NEW.payment_reference IS DISTINCT FROM OLD.payment_reference THEN
                RAISE EXCEPTION 'Immutable payment field "payment_reference" cannot be modified after insert.';
            END IF;
            IF NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key THEN
                RAISE EXCEPTION 'Immutable payment field "idempotency_key" cannot be modified after insert.';
            END IF;
            IF NEW.invoice_id IS DISTINCT FROM OLD.invoice_id THEN
                RAISE EXCEPTION 'Immutable payment field "invoice_id" cannot be modified after insert.';
            END IF;
            IF NEW.beneficiary_id IS DISTINCT FROM OLD.beneficiary_id THEN
                RAISE EXCEPTION 'Immutable payment field "beneficiary_id" cannot be modified after insert.';
            END IF;
            IF NEW.source_account_id IS DISTINCT FROM OLD.source_account_id THEN
                RAISE EXCEPTION 'Immutable payment field "source_account_id" cannot be modified after insert.';
            END IF;
            IF NEW.amount_minor IS DISTINCT FROM OLD.amount_minor THEN
                RAISE EXCEPTION 'Immutable payment field "amount_minor" cannot be modified after insert.';
            END IF;
            IF NEW.currency IS DISTINCT FROM OLD.currency THEN
                RAISE EXCEPTION 'Immutable payment field "currency" cannot be modified after insert.';
            END IF;
            IF NEW.proposed_by_type IS DISTINCT FROM OLD.proposed_by_type THEN
                RAISE EXCEPTION 'Immutable payment field "proposed_by_type" cannot be modified after insert.';
            END IF;
            IF NEW.proposed_by_id IS DISTINCT FROM OLD.proposed_by_id THEN
                RAISE EXCEPTION 'Immutable payment field "proposed_by_id" cannot be modified after insert.';
            END IF;
            IF NEW.purpose IS DISTINCT FROM OLD.purpose THEN
                RAISE EXCEPTION 'Immutable payment field "purpose" cannot be modified after insert.';
            END IF;
            IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'Immutable payment field "created_at" cannot be modified after insert.';
            END IF;

            -- 2. Validate existing and target statuses against the 8 approved states.
            IF OLD.status NOT IN (
                'proposed', 'gateway_approved', 'approved', 'executed',
                'rejected', 'failed', 'cancelled', 'reversed'
            ) THEN
                RAISE EXCEPTION 'Invalid existing payment status "%".', OLD.status;
            END IF;

            IF NEW.status NOT IN (
                'proposed', 'gateway_approved', 'approved', 'executed',
                'rejected', 'failed', 'cancelled', 'reversed'
            ) THEN
                RAISE EXCEPTION 'Invalid target payment status "%".', NEW.status;
            END IF;

            -- 3. Enforce legal state transitions and terminal-state protection.
            IF NEW.status IS DISTINCT FROM OLD.status THEN
                IF OLD.status IN ('rejected', 'cancelled', 'failed', 'reversed') THEN
                    RAISE EXCEPTION 'Illegal payment status transition from terminal state "%" to "%".',
                        OLD.status, NEW.status;
                END IF;

                IF NOT (
                    (OLD.status = 'proposed' AND NEW.status IN ('gateway_approved', 'rejected', 'cancelled'))
                    OR (OLD.status = 'gateway_approved' AND NEW.status IN ('approved', 'rejected', 'cancelled'))
                    OR (OLD.status = 'approved' AND NEW.status IN ('executed', 'failed', 'cancelled'))
                    OR (OLD.status = 'executed' AND NEW.status = 'reversed')
                ) THEN
                    RAISE EXCEPTION 'Illegal payment status transition from "%" to "%".',
                        OLD.status, NEW.status;
                END IF;
            END IF;

            -- 4. Protect lifecycle-dependent fields once finalized or in terminal states.
            IF OLD.gateway_decision_audit_id IS NOT NULL
               AND NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "gateway_decision_audit_id" cannot be modified once set.';
            END IF;
            IF OLD.approval_id IS NOT NULL
               AND NEW.approval_id IS DISTINCT FROM OLD.approval_id THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "approval_id" cannot be modified once set.';
            END IF;
            IF OLD.transaction_id IS NOT NULL
               AND NEW.transaction_id IS DISTINCT FROM OLD.transaction_id THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "transaction_id" cannot be modified once set.';
            END IF;
            IF OLD.executed_at IS NOT NULL
               AND NEW.executed_at IS DISTINCT FROM OLD.executed_at THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "executed_at" cannot be modified once set.';
            END IF;
            IF OLD.reversed_at IS NOT NULL
               AND NEW.reversed_at IS DISTINCT FROM OLD.reversed_at THEN
                RAISE EXCEPTION 'Lifecycle-protected payment field "reversed_at" cannot be modified once set.';
            END IF;

            IF OLD.status IN ('rejected', 'cancelled', 'failed', 'reversed') THEN
                IF NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id
                   OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
                   OR NEW.transaction_id IS DISTINCT FROM OLD.transaction_id
                   OR NEW.rejection_reason IS DISTINCT FROM OLD.rejection_reason
                   OR NEW.failure_reason IS DISTINCT FROM OLD.failure_reason
                   OR NEW.cancellation_reason IS DISTINCT FROM OLD.cancellation_reason
                   OR NEW.executed_at IS DISTINCT FROM OLD.executed_at
                   OR NEW.reversed_at IS DISTINCT FROM OLD.reversed_at THEN
                    RAISE EXCEPTION 'Payment in terminal state "%" cannot modify lifecycle fields.', OLD.status;
                END IF;
            END IF;

            -- 5. Validate required linkages, reason fields, and timestamp consistency
            --    for the target lifecycle status.
            IF NEW.status = 'proposed' THEN
                IF NEW.gateway_decision_audit_id IS NOT NULL
                   OR NEW.approval_id IS NOT NULL
                   OR NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "proposed" cannot carry gateway, approval, execution, reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'gateway_approved' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "gateway_approved" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NOT NULL
                   OR NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "gateway_approved" cannot carry approval, execution, reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'approved' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "approved" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "approved" requires non-null "approval_id".';
                END IF;
                IF NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "approved" cannot carry transaction, reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'executed' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "approval_id".';
                END IF;
                IF NEW.transaction_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "transaction_id".';
                END IF;
                IF NEW.executed_at IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "executed" requires non-null "executed_at".';
                END IF;
                IF NEW.reversed_at IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "executed" cannot carry reversal timestamp or rejection/failure/cancellation reasons.';
                END IF;
            ELSIF NEW.status = 'reversed' THEN
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "approval_id".';
                END IF;
                IF NEW.transaction_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "transaction_id".';
                END IF;
                IF NEW.executed_at IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "executed_at".';
                END IF;
                IF NEW.reversed_at IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "reversed_at".';
                END IF;
                IF NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "reversed" cannot carry rejection, failure, or cancellation reasons.';
                END IF;
            ELSIF NEW.status = 'rejected' THEN
                IF NEW.rejection_reason IS NULL OR length(trim(NEW.rejection_reason)) = 0 THEN
                    RAISE EXCEPTION 'Payment transition to "rejected" requires non-empty "rejection_reason".';
                END IF;
                IF NEW.approval_id IS NOT NULL
                   OR NEW.transaction_id IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "rejected" cannot carry approval, transaction, failure/cancellation reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'cancelled' THEN
                IF NEW.cancellation_reason IS NULL OR length(trim(NEW.cancellation_reason)) = 0 THEN
                    RAISE EXCEPTION 'Payment transition to "cancelled" requires non-empty "cancellation_reason".';
                END IF;
                IF OLD.status = 'proposed'
                   AND (NEW.gateway_decision_audit_id IS NOT NULL OR NEW.approval_id IS NOT NULL) THEN
                    RAISE EXCEPTION 'Payment cancelled from "proposed" cannot carry gateway or approval linkage.';
                END IF;
                IF OLD.status = 'gateway_approved' AND NEW.approval_id IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment cancelled from "gateway_approved" cannot carry approval linkage.';
                END IF;
                IF NEW.transaction_id IS NOT NULL
                   OR NEW.rejection_reason IS NOT NULL
                   OR NEW.failure_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "cancelled" cannot carry transaction, rejection/failure reason, or settlement timestamps.';
                END IF;
            ELSIF NEW.status = 'failed' THEN
                IF NEW.failure_reason IS NULL OR length(trim(NEW.failure_reason)) = 0 THEN
                    RAISE EXCEPTION 'Payment transition to "failed" requires non-empty "failure_reason".';
                END IF;
                IF NEW.gateway_decision_audit_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "failed" requires non-null "gateway_decision_audit_id".';
                END IF;
                IF NEW.approval_id IS NULL THEN
                    RAISE EXCEPTION 'Payment transition to "failed" requires non-null "approval_id".';
                END IF;
                IF NEW.rejection_reason IS NOT NULL
                   OR NEW.cancellation_reason IS NOT NULL
                   OR NEW.executed_at IS NOT NULL
                   OR NEW.reversed_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Payment in status "failed" cannot carry rejection/cancellation reason or settlement timestamps.';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;;

CREATE TRIGGER trg_payments_enforce_state_transition
        BEFORE UPDATE ON public.payments
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payments_enforce_state_transition();;

UPDATE alembic_version SET version_num='0005_payment_state_transitions' WHERE alembic_version.version_num = '0004_append_only_triggers';

-- Running upgrade 0005_payment_state_transitions -> 0006_ledger_reconciliation

CREATE OR REPLACE FUNCTION public.fn_validate_transaction_ledger(
            p_transaction_id uuid
        )
        RETURNS void
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_tx public.transactions%ROWTYPE;
            v_orig public.transactions%ROWTYPE;
            v_src_acct public.accounts%ROWTYPE;
            v_dst_acct public.accounts%ROWTYPE;
            v_entry1 public.ledger_entries%ROWTYPE;
            v_entry2 public.ledger_entries%ROWTYPE;
            v_entry_count bigint;
            v_debit_count bigint;
            v_credit_count bigint;
            v_debit_sum bigint;
            v_credit_sum bigint;
            v_currency_mismatch_count bigint;
        BEGIN
            SELECT *
            INTO v_tx
            FROM public.transactions
            WHERE id = p_transaction_id;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            -- Validate full-reversal mirroring whenever a reversal links an original tx.
            IF v_tx.reverses_transaction_id IS NOT NULL THEN
                SELECT *
                INTO v_orig
                FROM public.transactions
                WHERE id = v_tx.reverses_transaction_id;

                IF NOT FOUND THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: original transaction "%" does not exist.',
                        v_tx.reverses_transaction_id;
                END IF;

                IF v_orig.status <> 'executed' THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: original transaction "%" must be executed (found "%").',
                        v_orig.id, v_orig.status;
                END IF;

                IF v_orig.transaction_type IN ('reversal', 'opening_balance') THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: original transaction "%" of type "%" cannot be reversed.',
                        v_orig.id, v_orig.transaction_type;
                END IF;

                IF v_tx.amount_minor <> v_orig.amount_minor
                   OR v_tx.currency <> v_orig.currency THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: reversal "%" amount/currency must match original transaction "%".',
                        v_tx.id, v_orig.id;
                END IF;

                IF v_tx.source_account_id <> v_orig.destination_account_id
                   OR v_tx.destination_account_id <> v_orig.source_account_id THEN
                    RAISE EXCEPTION 'Reversal reconciliation violation: reversal "%" must swap source and destination accounts of "%".',
                        v_tx.id, v_orig.id;
                END IF;
            END IF;

            SELECT
                COUNT(*),
                COUNT(*) FILTER (WHERE entry_type = 'debit'),
                COUNT(*) FILTER (WHERE entry_type = 'credit'),
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'debit'), 0),
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'credit'), 0),
                COUNT(*) FILTER (WHERE currency <> v_tx.currency)
            INTO
                v_entry_count,
                v_debit_count,
                v_credit_count,
                v_debit_sum,
                v_credit_sum,
                v_currency_mismatch_count
            FROM public.ledger_entries
            WHERE transaction_id = v_tx.id;

            IF v_tx.status <> 'executed' THEN
                IF v_entry_count <> 0 THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: non-executed transaction "%" (status "%") must have 0 ledger entries, found %.',
                        v_tx.id, v_tx.status, v_entry_count;
                END IF;
                RETURN;
            END IF;

            IF v_entry_count <> 2 THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" must have exactly 2 ledger entries, found %.',
                    v_tx.id, v_entry_count;
            END IF;

            IF v_debit_count <> 1 OR v_credit_count <> 1 THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" must contain 1 debit and 1 credit entry.',
                    v_tx.id;
            END IF;

            IF v_debit_sum <> v_tx.amount_minor OR v_credit_sum <> v_tx.amount_minor THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" debit/credit totals (% / %) must equal amount_minor (%).',
                    v_tx.id, v_debit_sum, v_credit_sum, v_tx.amount_minor;
            END IF;

            IF v_currency_mismatch_count <> 0 THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: all ledger entries for transaction "%" must use currency "%".',
                    v_tx.id, v_tx.currency;
            END IF;

            SELECT *
            INTO v_entry1
            FROM public.ledger_entries
            WHERE transaction_id = v_tx.id AND entry_index = 1;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" is missing entry_index 1.',
                    v_tx.id;
            END IF;

            SELECT *
            INTO v_entry2
            FROM public.ledger_entries
            WHERE transaction_id = v_tx.id AND entry_index = 2;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: executed transaction "%" is missing entry_index 2.',
                    v_tx.id;
            END IF;

            IF v_entry1.entry_type <> 'debit'
               OR v_entry1.account_id <> v_tx.source_account_id THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: entry_index 1 for transaction "%" must DEBIT source_account_id "%".',
                    v_tx.id, v_tx.source_account_id;
            END IF;

            IF v_entry2.entry_type <> 'credit'
               OR v_entry2.account_id <> v_tx.destination_account_id THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: entry_index 2 for transaction "%" must CREDIT destination_account_id "%".',
                    v_tx.id, v_tx.destination_account_id;
            END IF;

            SELECT *
            INTO v_src_acct
            FROM public.accounts
            WHERE id = v_tx.source_account_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: source account "%" does not exist.',
                    v_tx.source_account_id;
            END IF;

            SELECT *
            INTO v_dst_acct
            FROM public.accounts
            WHERE id = v_tx.destination_account_id;

            IF NOT FOUND THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: destination account "%" does not exist.',
                    v_tx.destination_account_id;
            END IF;

            IF v_src_acct.status = 'closed' OR v_dst_acct.status = 'closed' THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: closed accounts cannot participate in executed transaction "%".',
                    v_tx.id;
            END IF;

            IF v_src_acct.currency <> v_tx.currency
               OR v_dst_acct.currency <> v_tx.currency THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: account currencies must match transaction "%" currency "%".',
                    v_tx.id, v_tx.currency;
            END IF;

            IF v_tx.transaction_type IN ('opening_balance', 'simulated_credit') THEN
                IF v_src_acct.account_type <> 'clearing'
                   OR v_dst_acct.account_type NOT IN ('treasury', 'operating') THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: "%" requires clearing -> treasury/operating accounts.',
                        v_tx.transaction_type;
                END IF;
            ELSIF v_tx.transaction_type = 'internal_transfer' THEN
                IF v_src_acct.normal_balance <> 'credit'
                   OR v_dst_acct.normal_balance <> 'credit' THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: "internal_transfer" requires credit-normal (treasury/operating) accounts.';
                END IF;
            ELSIF v_tx.transaction_type = 'simulated_payout' THEN
                IF v_src_acct.account_type <> 'operating'
                   OR v_dst_acct.account_type <> 'clearing' THEN
                    RAISE EXCEPTION 'Ledger reconciliation violation: "simulated_payout" requires operating -> clearing accounts.';
                END IF;
            ELSIF v_tx.transaction_type <> 'reversal' THEN
                RAISE EXCEPTION 'Ledger reconciliation violation: unsupported transaction_type "%".',
                    v_tx.transaction_type;
            END IF;
        END;
        $$;;

CREATE OR REPLACE FUNCTION public.fn_validate_account_balance(
            p_account_id uuid
        )
        RETURNS void
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_acct public.accounts%ROWTYPE;
            v_debit_sum bigint;
            v_credit_sum bigint;
            v_currency_mismatch_count bigint;
            v_derived_balance bigint;
        BEGIN
            SELECT *
            INTO v_acct
            FROM public.accounts
            WHERE id = p_account_id
            FOR SHARE;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            SELECT
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'debit'), 0),
                COALESCE(SUM(amount_minor) FILTER (WHERE entry_type = 'credit'), 0),
                COUNT(*) FILTER (WHERE currency <> v_acct.currency)
            INTO
                v_debit_sum,
                v_credit_sum,
                v_currency_mismatch_count
            FROM public.ledger_entries
            WHERE account_id = v_acct.id;

            IF v_currency_mismatch_count <> 0 THEN
                RAISE EXCEPTION 'Account balance reconciliation violation: ledger entries for account "%" must match currency "%".',
                    v_acct.id, v_acct.currency;
            END IF;

            IF v_acct.normal_balance = 'credit' THEN
                v_derived_balance := v_credit_sum - v_debit_sum;
            ELSIF v_acct.normal_balance = 'debit' THEN
                v_derived_balance := v_debit_sum - v_credit_sum;
            ELSE
                RAISE EXCEPTION 'Account balance reconciliation violation: invalid normal_balance "%" on account "%".',
                    v_acct.normal_balance, v_acct.id;
            END IF;

            IF v_derived_balance < 0 THEN
                RAISE EXCEPTION 'Account balance reconciliation violation: ledger-derived balance (%) for account "%" cannot be negative.',
                    v_derived_balance, v_acct.id;
            END IF;

            IF v_acct.balance_minor <> v_derived_balance THEN
                RAISE EXCEPTION 'Account balance reconciliation violation: account "%" balance_minor (%) does not match ledger-derived balance (%).',
                    v_acct.id, v_acct.balance_minor, v_derived_balance;
            END IF;
        END;
        $$;;

CREATE OR REPLACE FUNCTION public.fn_transactions_deferred_reconcile()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_transaction_ledger(NEW.id);
            RETURN NULL;
        END;
        $$;;

CREATE OR REPLACE FUNCTION public.fn_ledger_entries_deferred_reconcile()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_transaction_ledger(NEW.transaction_id);
            PERFORM public.fn_validate_account_balance(NEW.account_id);
            RETURN NULL;
        END;
        $$;;

CREATE OR REPLACE FUNCTION public.fn_accounts_deferred_reconcile()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_account_balance(NEW.id);
            RETURN NULL;
        END;
        $$;;

CREATE CONSTRAINT TRIGGER trg_transactions_reconcile_ledger
        AFTER INSERT OR UPDATE OF
            status,
            amount_minor,
            currency,
            source_account_id,
            destination_account_id,
            transaction_type,
            reverses_transaction_id
        ON public.transactions
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_transactions_deferred_reconcile();;

CREATE CONSTRAINT TRIGGER trg_ledger_entries_reconcile_ledger
        AFTER INSERT ON public.ledger_entries
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_ledger_entries_deferred_reconcile();;

CREATE CONSTRAINT TRIGGER trg_accounts_reconcile_balance
        AFTER INSERT OR UPDATE OF balance_minor, account_type, normal_balance
        ON public.accounts
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_accounts_deferred_reconcile();;

UPDATE alembic_version SET version_num='0006_ledger_reconciliation' WHERE alembic_version.version_num = '0005_payment_state_transitions';

-- Running upgrade 0006_ledger_reconciliation -> 0007_audit_hash_chain

CREATE OR REPLACE FUNCTION public.fn_canonical_jsonb_text(val jsonb)
        RETURNS text
        LANGUAGE sql
        IMMUTABLE
        SET search_path = pg_catalog, public
        AS $$
        SELECT CASE
            WHEN val IS NULL THEN 'null'
            WHEN pg_catalog.jsonb_typeof(val) = 'object' THEN
                '{' || COALESCE(
                    (
                        SELECT pg_catalog.string_agg(
                            pg_catalog.to_json(k)::text
                            || ':'
                            || public.fn_canonical_jsonb_text(v),
                            ','
                            ORDER BY k COLLATE "C" ASC
                        )
                        FROM pg_catalog.jsonb_each(val) AS t(k, v)
                    ),
                    ''
                ) || '}'
            WHEN pg_catalog.jsonb_typeof(val) = 'array' THEN
                '[' || COALESCE(
                    (
                        SELECT pg_catalog.string_agg(
                            public.fn_canonical_jsonb_text(elem),
                            ','
                            ORDER BY ord
                        )
                        FROM pg_catalog.jsonb_array_elements(val) WITH ORDINALITY AS t(elem, ord)
                    ),
                    ''
                ) || ']'
            ELSE val::text
        END;
        $$;;

CREATE OR REPLACE FUNCTION public.fn_audit_events_enforce_hash_chain()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_last_seq bigint;
            v_last_event_hash text;
            v_created_utc timestamp without time zone;
            v_created_at_iso text;
            v_payload jsonb;
            v_canonical_json text;
            v_expected_hash text;
        BEGIN
            -- Defer NULL checks on required columns to table NOT NULL constraints.
            IF NEW.seq IS NULL
               OR NEW.prev_hash IS NULL
               OR NEW.event_hash IS NULL
               OR NEW.event_type IS NULL
               OR NEW.outcome IS NULL
               OR NEW.actor_type IS NULL
               OR NEW.actor_id IS NULL
               OR NEW.details IS NULL
               OR NEW.created_at IS NULL THEN
                RETURN NEW;
            END IF;

            IF NEW.seq < 1 THEN
                RAISE EXCEPTION 'Audit hash-chain violation: seq must be >= 1, got %.',
                    NEW.seq;
            END IF;

            IF NEW.prev_hash::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'Audit hash-chain violation: prev_hash must be a 64-character lowercase hex digest.';
            END IF;

            IF NEW.event_hash::text !~ '^[0-9a-f]{64}$' THEN
                RAISE EXCEPTION 'Audit hash-chain violation: event_hash must be a 64-character lowercase hex digest.';
            END IF;

            -- Serialize chain validation/appends across concurrent transactions.
            PERFORM pg_catalog.pg_advisory_xact_lock(
                pg_catalog.hashtextextended('finguard.audit_events.hash_chain', 0)
            );

            SELECT seq, event_hash::text
            INTO v_last_seq, v_last_event_hash
            FROM public.audit_events
            ORDER BY seq DESC
            LIMIT 1;

            IF v_last_seq IS NULL THEN
                IF NEW.seq <> 1 THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: first audit event must have seq = 1, got %.',
                        NEW.seq;
                END IF;
                IF NEW.prev_hash::text <> pg_catalog.repeat('0', 64) THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: first audit event must use genesis prev_hash.';
                END IF;
            ELSE
                IF NEW.seq <> v_last_seq + 1 THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: expected seq %, got %.',
                        v_last_seq + 1, NEW.seq;
                END IF;
                IF NEW.prev_hash::text <> v_last_event_hash THEN
                    RAISE EXCEPTION 'Audit hash-chain violation: prev_hash does not match prior event_hash for seq %.',
                        v_last_seq;
                END IF;
            END IF;

            v_created_utc := NEW.created_at AT TIME ZONE 'UTC';
            IF pg_catalog.date_trunc('second', v_created_utc) = v_created_utc THEN
                v_created_at_iso := pg_catalog.to_char(
                    v_created_utc,
                    'YYYY-MM-DD"T"HH24:MI:SS"+00:00"'
                );
            ELSE
                v_created_at_iso := pg_catalog.to_char(
                    v_created_utc,
                    'YYYY-MM-DD"T"HH24:MI:SS.US"+00:00"'
                );
            END IF;

            v_payload := pg_catalog.jsonb_build_object(
                'account_id', CASE WHEN NEW.account_id IS NULL THEN NULL ELSE NEW.account_id::text END,
                'actor_id', NEW.actor_id,
                'actor_type', NEW.actor_type,
                'attempt_id', CASE WHEN NEW.attempt_id IS NULL THEN NULL ELSE NEW.attempt_id::text END,
                'correlation_id', NEW.correlation_id,
                'created_at', v_created_at_iso,
                'details', NEW.details,
                'event_type', NEW.event_type,
                'outcome', NEW.outcome,
                'payment_id', CASE WHEN NEW.payment_id IS NULL THEN NULL ELSE NEW.payment_id::text END,
                'prev_hash', NEW.prev_hash::text,
                'seq', NEW.seq,
                'transaction_id', CASE WHEN NEW.transaction_id IS NULL THEN NULL ELSE NEW.transaction_id::text END
            );

            v_canonical_json := public.fn_canonical_jsonb_text(v_payload);
            v_expected_hash := pg_catalog.encode(
                pg_catalog.sha256(pg_catalog.convert_to(v_canonical_json, 'UTF8')),
                'hex'
            );

            IF NEW.event_hash::text <> v_expected_hash THEN
                RAISE EXCEPTION 'Audit hash-chain violation: event_hash does not match canonical SHA-256 payload digest.';
            END IF;

            RETURN NEW;
        END;
        $$;;

CREATE TRIGGER trg_audit_events_enforce_hash_chain
        BEFORE INSERT ON public.audit_events
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_audit_events_enforce_hash_chain();;

UPDATE alembic_version SET version_num='0007_audit_hash_chain' WHERE alembic_version.version_num = '0006_ledger_reconciliation';

-- Running upgrade 0007_audit_hash_chain -> 0008_column_level_update_grants

REVOKE UPDATE ON TABLE public.accounts FROM finguard_bank_runtime;;

REVOKE UPDATE ON TABLE public.transactions FROM finguard_bank_runtime;;

REVOKE UPDATE ON TABLE public.beneficiaries FROM finguard_bank_runtime;;

REVOKE UPDATE ON TABLE public.invoices FROM finguard_bank_runtime;;

REVOKE UPDATE ON TABLE public.payments FROM finguard_bank_runtime;;

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.ledger_entries FROM finguard_bank_runtime;;

REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.audit_events FROM finguard_bank_runtime;;

REVOKE ALL ON TABLE public.alembic_version FROM finguard_bank_runtime;;

GRANT UPDATE (balance_minor, status, updated_at) ON TABLE public.accounts TO finguard_bank_runtime;;

GRANT UPDATE (status, current_attempt_id, executed_at) ON TABLE public.transactions TO finguard_bank_runtime;;

GRANT UPDATE (status, is_allowlisted, updated_at) ON TABLE public.beneficiaries TO finguard_bank_runtime;;

GRANT UPDATE (status, updated_at) ON TABLE public.invoices TO finguard_bank_runtime;;

GRANT UPDATE (status, rejection_reason, failure_reason, cancellation_reason, gateway_decision_audit_id, approval_id, transaction_id, updated_at, executed_at, reversed_at) ON TABLE public.payments TO finguard_bank_runtime;;

UPDATE alembic_version SET version_num='0008_column_level_update_grants' WHERE alembic_version.version_num = '0007_audit_hash_chain';

-- Running upgrade 0008_column_level_update_grants -> 0009_stage2_security_hardening

CREATE OR REPLACE FUNCTION public.fn_payments_enforce_initial_state()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF NEW.status IS DISTINCT FROM 'proposed' THEN
                RAISE EXCEPTION 'Invalid initial payment status "%": new payments must start in "proposed".',
                    NEW.status;
            END IF;

            IF NEW.gateway_decision_audit_id IS NOT NULL
               OR NEW.approval_id IS NOT NULL
               OR NEW.transaction_id IS NOT NULL
               OR NEW.rejection_reason IS NOT NULL
               OR NEW.failure_reason IS NOT NULL
               OR NEW.cancellation_reason IS NOT NULL
               OR NEW.executed_at IS NOT NULL
               OR NEW.reversed_at IS NOT NULL THEN
                RAISE EXCEPTION 'New payment in status "proposed" cannot carry gateway, approval, execution, reason, or settlement timestamps.';
            END IF;

            RETURN NEW;
        END;
        $$;;

CREATE TRIGGER trg_payments_enforce_initial_state
        BEFORE INSERT ON public.payments
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payments_enforce_initial_state();;

CREATE OR REPLACE FUNCTION public.fn_transactions_require_active_accounts()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_tx public.transactions%ROWTYPE;
            v_first_id uuid;
            v_second_id uuid;
            v_acct_row record;
            v_src_status text;
            v_dst_status text;
        BEGIN
            SELECT *
            INTO v_tx
            FROM public.transactions
            WHERE id = NEW.id;

            IF NOT FOUND OR v_tx.status <> 'executed' THEN
                RETURN NULL;
            END IF;

            IF v_tx.source_account_id <= v_tx.destination_account_id THEN
                v_first_id := v_tx.source_account_id;
                v_second_id := v_tx.destination_account_id;
            ELSE
                v_first_id := v_tx.destination_account_id;
                v_second_id := v_tx.source_account_id;
            END IF;

            -- Lock accounts FOR SHARE in ascending UUID order to prevent concurrent status races.
            FOR v_acct_row IN
                SELECT id, status
                FROM public.accounts
                WHERE id IN (v_first_id, v_second_id)
                ORDER BY id ASC
                FOR SHARE
            LOOP
                IF v_acct_row.id = v_tx.source_account_id THEN
                    v_src_status := v_acct_row.status;
                END IF;
                IF v_acct_row.id = v_tx.destination_account_id THEN
                    v_dst_status := v_acct_row.status;
                END IF;
            END LOOP;

            IF v_src_status IS DISTINCT FROM 'active'
               OR v_dst_status IS DISTINCT FROM 'active' THEN
                RAISE EXCEPTION 'Account status violation: executed transaction "%" requires active accounts (source status "%", destination status "%").',
                    v_tx.id, COALESCE(v_src_status, '<missing>'), COALESCE(v_dst_status, '<missing>');
            END IF;

            RETURN NULL;
        END;
        $$;;

CREATE CONSTRAINT TRIGGER trg_transactions_require_active_accounts
        AFTER INSERT OR UPDATE OF
            status,
            source_account_id,
            destination_account_id
        ON public.transactions
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_transactions_require_active_accounts();;

UPDATE alembic_version SET version_num='0009_stage2_security_hardening' WHERE alembic_version.version_num = '0008_column_level_update_grants';

-- Running upgrade 0009_stage2_security_hardening -> 0010_beneficiary_allowlisted_at

ALTER TABLE beneficiaries ADD COLUMN allowlisted_at TIMESTAMP WITH TIME ZONE;

UPDATE beneficiaries SET allowlisted_at = CASE WHEN is_allowlisted THEN created_at ELSE NULL END;

ALTER TABLE beneficiaries ADD CONSTRAINT ck_beneficiaries_allowlisted_at_consistency CHECK ((is_allowlisted = true AND allowlisted_at IS NOT NULL) OR (is_allowlisted = false AND allowlisted_at IS NULL));

CREATE FUNCTION public.enforce_beneficiary_insert_allowlisted_at()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            current_utc TIMESTAMPTZ := pg_catalog.clock_timestamp();
        BEGIN
            IF NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS NULL THEN
                    RAISE EXCEPTION 'allowlisted_at is required when is_allowlisted is true';
                END IF;
                IF NEW.allowlisted_at < current_utc - interval '5 seconds'
                   OR NEW.allowlisted_at > current_utc + interval '5 seconds' THEN
                    RAISE EXCEPTION
                        'allowlisted_at must reflect current UTC time on initial allowlisting';
                END IF;
            ELSE
                IF NEW.allowlisted_at IS NOT NULL THEN
                    RAISE EXCEPTION 'allowlisted_at must be NULL when is_allowlisted is false';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;;

CREATE TRIGGER trg_beneficiaries_insert_allowlisted_at
        BEFORE INSERT ON public.beneficiaries
        FOR EACH ROW
        EXECUTE FUNCTION public.enforce_beneficiary_insert_allowlisted_at();;

CREATE FUNCTION public.enforce_beneficiary_update_lifecycle()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            current_utc TIMESTAMPTZ := pg_catalog.clock_timestamp();
        BEGIN
            IF NEW.id IS DISTINCT FROM OLD.id
               OR NEW.beneficiary_code IS DISTINCT FROM OLD.beneficiary_code
               OR NEW.legal_name IS DISTINCT FROM OLD.legal_name
               OR NEW.display_name IS DISTINCT FROM OLD.display_name
               OR NEW.bank_name IS DISTINCT FROM OLD.bank_name
               OR NEW.bank_account_number IS DISTINCT FROM OLD.bank_account_number
               OR NEW.routing_code IS DISTINCT FROM OLD.routing_code
               OR NEW.currency IS DISTINCT FROM OLD.currency
               OR NEW.created_by IS DISTINCT FROM OLD.created_by
               OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'immutable beneficiary fields cannot be modified';
            END IF;

            IF OLD.status = 'archived' THEN
                IF NEW.status IS DISTINCT FROM OLD.status
                   OR NEW.is_allowlisted IS DISTINCT FROM OLD.is_allowlisted
                   OR NEW.allowlisted_at IS DISTINCT FROM OLD.allowlisted_at THEN
                    RAISE EXCEPTION 'archived beneficiary is terminal and cannot be modified';
                END IF;
            ELSIF NEW.status IS DISTINCT FROM OLD.status THEN
                IF NOT (
                    (OLD.status = 'active' AND NEW.status IN ('suspended', 'archived'))
                    OR (OLD.status = 'suspended' AND NEW.status IN ('active', 'archived'))
                ) THEN
                    RAISE EXCEPTION
                        'invalid beneficiary status transition from % to %',
                        OLD.status,
                        NEW.status;
                END IF;
            END IF;

            IF NOT OLD.is_allowlisted AND NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS NULL THEN
                    RAISE EXCEPTION 'allowlisted_at is required when allowlisting a beneficiary';
                END IF;
                IF NEW.allowlisted_at < current_utc - interval '5 seconds'
                   OR NEW.allowlisted_at > current_utc + interval '5 seconds' THEN
                    RAISE EXCEPTION
                        'allowlisted_at must reflect current UTC time when allowlisting';
                END IF;
            ELSIF OLD.is_allowlisted AND NOT NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS NOT NULL THEN
                    RAISE EXCEPTION 'allowlisted_at must be cleared when unallowlisting';
                END IF;
            ELSIF OLD.is_allowlisted AND NEW.is_allowlisted THEN
                IF NEW.allowlisted_at IS DISTINCT FROM OLD.allowlisted_at THEN
                    RAISE EXCEPTION
                        'allowlisted_at cannot be modified while is_allowlisted remains true';
                END IF;
            ELSE
                IF NEW.allowlisted_at IS NOT NULL THEN
                    RAISE EXCEPTION 'allowlisted_at must remain NULL while is_allowlisted is false';
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;;

CREATE TRIGGER trg_beneficiaries_update_lifecycle
        BEFORE UPDATE ON public.beneficiaries
        FOR EACH ROW
        EXECUTE FUNCTION public.enforce_beneficiary_update_lifecycle();;

DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                EXECUTE 'REVOKE UPDATE ON TABLE public.beneficiaries FROM finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (status, is_allowlisted, allowlisted_at, updated_at) ON TABLE public.beneficiaries TO finguard_bank_runtime';
            END IF;
        END
        $$;;

UPDATE alembic_version SET version_num='0010_beneficiary_allowlisted_at' WHERE alembic_version.version_num = '0009_stage2_security_hardening';

-- Running upgrade 0010_beneficiary_allowlisted_at -> 0011_payment_review_and_reservations

DROP INDEX uq_payments_active_invoice;

ALTER TABLE payments DROP CONSTRAINT ck_payments_status_valid;

ALTER TABLE payments ADD CONSTRAINT ck_payments_status_valid CHECK (status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed', 'rejected', 'failed', 'cancelled', 'reversed'));

CREATE UNIQUE INDEX uq_payments_active_invoice ON payments (invoice_id) WHERE status IN ('proposed', 'pending_review', 'gateway_approved', 'approved', 'executed');

CREATE INDEX ix_payments_spend_accounting ON payments (source_account_id, executed_at) WHERE status IN ('executed', 'reversed');

CREATE TABLE payment_reservations (
    id UUID NOT NULL, 
    payment_id UUID NOT NULL, 
    source_account_id UUID NOT NULL, 
    amount_minor BIGINT NOT NULL, 
    currency CHAR(3) NOT NULL, 
    status VARCHAR(24) NOT NULL, 
    created_at TIMESTAMP WITH TIME ZONE DEFAULT now() NOT NULL, 
    released_at TIMESTAMP WITH TIME ZONE, 
    CONSTRAINT pk_payment_reservations PRIMARY KEY (id), 
    CONSTRAINT ck_payment_reservations_amount_positive CHECK (amount_minor > 0), 
    CONSTRAINT ck_payment_reservations_currency_inr_only CHECK (currency = 'INR'), 
    CONSTRAINT ck_payment_reservations_status_valid CHECK (status IN ('active', 'released', 'consumed')), 
    CONSTRAINT ck_payment_reservations_released_at_consistency CHECK ((status = 'released' AND released_at IS NOT NULL) OR (status <> 'released' AND released_at IS NULL)), 
    CONSTRAINT fk_payment_reservations_payment_id_payments FOREIGN KEY(payment_id) REFERENCES payments (id) ON DELETE RESTRICT, 
    CONSTRAINT fk_payment_reservations_source_account_id_accounts FOREIGN KEY(source_account_id) REFERENCES accounts (id) ON DELETE RESTRICT, 
    CONSTRAINT uq_payment_reservations_payment_id UNIQUE (payment_id)
);

CREATE INDEX ix_payment_reservations_source_account_status_created ON payment_reservations (source_account_id, status, created_at);

CREATE INDEX ix_payment_reservations_status ON payment_reservations (status);

CREATE OR REPLACE FUNCTION public.fn_payments_enforce_state_transition()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    -- 1. Core business, payee, invoice, amount, and origin fields are
    --    unconditionally immutable after insert (TOCTOU protection).
    IF NEW.id IS DISTINCT FROM OLD.id THEN
        RAISE EXCEPTION 'Immutable payment field "id" cannot be modified after insert.';
    END IF;
    IF NEW.payment_reference IS DISTINCT FROM OLD.payment_reference THEN
        RAISE EXCEPTION 'Immutable payment field "payment_reference" cannot be modified after insert.';
    END IF;
    IF NEW.idempotency_key IS DISTINCT FROM OLD.idempotency_key THEN
        RAISE EXCEPTION 'Immutable payment field "idempotency_key" cannot be modified after insert.';
    END IF;
    IF NEW.invoice_id IS DISTINCT FROM OLD.invoice_id THEN
        RAISE EXCEPTION 'Immutable payment field "invoice_id" cannot be modified after insert.';
    END IF;
    IF NEW.beneficiary_id IS DISTINCT FROM OLD.beneficiary_id THEN
        RAISE EXCEPTION 'Immutable payment field "beneficiary_id" cannot be modified after insert.';
    END IF;
    IF NEW.source_account_id IS DISTINCT FROM OLD.source_account_id THEN
        RAISE EXCEPTION 'Immutable payment field "source_account_id" cannot be modified after insert.';
    END IF;
    IF NEW.amount_minor IS DISTINCT FROM OLD.amount_minor THEN
        RAISE EXCEPTION 'Immutable payment field "amount_minor" cannot be modified after insert.';
    END IF;
    IF NEW.currency IS DISTINCT FROM OLD.currency THEN
        RAISE EXCEPTION 'Immutable payment field "currency" cannot be modified after insert.';
    END IF;
    IF NEW.proposed_by_type IS DISTINCT FROM OLD.proposed_by_type THEN
        RAISE EXCEPTION 'Immutable payment field "proposed_by_type" cannot be modified after insert.';
    END IF;
    IF NEW.proposed_by_id IS DISTINCT FROM OLD.proposed_by_id THEN
        RAISE EXCEPTION 'Immutable payment field "proposed_by_id" cannot be modified after insert.';
    END IF;
    IF NEW.purpose IS DISTINCT FROM OLD.purpose THEN
        RAISE EXCEPTION 'Immutable payment field "purpose" cannot be modified after insert.';
    END IF;
    IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'Immutable payment field "created_at" cannot be modified after insert.';
    END IF;

    -- 2. Validate existing and target statuses against the 9 Stage 3 states.
    IF OLD.status NOT IN (
        'proposed', 'pending_review', 'gateway_approved', 'approved', 'executed',
        'rejected', 'failed', 'cancelled', 'reversed'
    ) THEN
        RAISE EXCEPTION 'Invalid existing payment status "%".', OLD.status;
    END IF;

    IF NEW.status NOT IN (
        'proposed', 'pending_review', 'gateway_approved', 'approved', 'executed',
        'rejected', 'failed', 'cancelled', 'reversed'
    ) THEN
        RAISE EXCEPTION 'Invalid target payment status "%".', NEW.status;
    END IF;

    -- 3. Enforce legal state transitions and terminal-state protection.
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF OLD.status IN ('rejected', 'cancelled', 'failed', 'reversed') THEN
            RAISE EXCEPTION 'Illegal payment status transition from terminal state "%" to "%".',
                OLD.status, NEW.status;
        END IF;

        IF NOT (
            (OLD.status = 'proposed' AND NEW.status IN ('pending_review', 'gateway_approved', 'rejected', 'cancelled'))
            OR (OLD.status = 'pending_review' AND NEW.status IN ('gateway_approved', 'rejected', 'cancelled'))
            OR (OLD.status = 'gateway_approved' AND NEW.status IN ('approved', 'rejected', 'cancelled'))
            OR (OLD.status = 'approved' AND NEW.status IN ('executed', 'failed', 'cancelled'))
            OR (OLD.status = 'executed' AND NEW.status = 'reversed')
        ) THEN
            RAISE EXCEPTION 'Illegal payment status transition from "%" to "%".',
                OLD.status, NEW.status;
        END IF;
    END IF;

    -- 4. Protect lifecycle-dependent fields once finalized or in terminal states.
    IF OLD.gateway_decision_audit_id IS NOT NULL
       AND NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id THEN
        RAISE EXCEPTION 'Lifecycle-protected payment field "gateway_decision_audit_id" cannot be modified once set.';
    END IF;
    IF OLD.approval_id IS NOT NULL
       AND NEW.approval_id IS DISTINCT FROM OLD.approval_id THEN
        RAISE EXCEPTION 'Lifecycle-protected payment field "approval_id" cannot be modified once set.';
    END IF;
    IF OLD.transaction_id IS NOT NULL
       AND NEW.transaction_id IS DISTINCT FROM OLD.transaction_id THEN
        RAISE EXCEPTION 'Lifecycle-protected payment field "transaction_id" cannot be modified once set.';
    END IF;
    IF OLD.executed_at IS NOT NULL
       AND NEW.executed_at IS DISTINCT FROM OLD.executed_at THEN
        RAISE EXCEPTION 'Lifecycle-protected payment field "executed_at" cannot be modified once set.';
    END IF;
    IF OLD.reversed_at IS NOT NULL
       AND NEW.reversed_at IS DISTINCT FROM OLD.reversed_at THEN
        RAISE EXCEPTION 'Lifecycle-protected payment field "reversed_at" cannot be modified once set.';
    END IF;

    IF OLD.status IN ('rejected', 'cancelled', 'failed', 'reversed') THEN
        IF NEW.gateway_decision_audit_id IS DISTINCT FROM OLD.gateway_decision_audit_id
           OR NEW.approval_id IS DISTINCT FROM OLD.approval_id
           OR NEW.transaction_id IS DISTINCT FROM OLD.transaction_id
           OR NEW.rejection_reason IS DISTINCT FROM OLD.rejection_reason
           OR NEW.failure_reason IS DISTINCT FROM OLD.failure_reason
           OR NEW.cancellation_reason IS DISTINCT FROM OLD.cancellation_reason
           OR NEW.executed_at IS DISTINCT FROM OLD.executed_at
           OR NEW.reversed_at IS DISTINCT FROM OLD.reversed_at THEN
            RAISE EXCEPTION 'Payment in terminal state "%" cannot modify lifecycle fields.', OLD.status;
        END IF;
    END IF;

    -- 5. Validate required linkages, reason fields, and timestamp consistency
    --    for the target lifecycle status.
    IF NEW.status = 'proposed' THEN
        IF NEW.gateway_decision_audit_id IS NOT NULL
           OR NEW.approval_id IS NOT NULL
           OR NEW.transaction_id IS NOT NULL
           OR NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "proposed" cannot carry gateway, approval, execution, reason, or settlement timestamps.';
        END IF;
    ELSIF NEW.status = 'pending_review' THEN
        IF NEW.gateway_decision_audit_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "pending_review" requires non-null "gateway_decision_audit_id".';
        END IF;
        IF NEW.approval_id IS NOT NULL
           OR NEW.transaction_id IS NOT NULL
           OR NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "pending_review" cannot carry approval, execution, reason, or settlement timestamps.';
        END IF;
    ELSIF NEW.status = 'gateway_approved' THEN
        IF NEW.gateway_decision_audit_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "gateway_approved" requires non-null "gateway_decision_audit_id".';
        END IF;
        IF NEW.approval_id IS NOT NULL
           OR NEW.transaction_id IS NOT NULL
           OR NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "gateway_approved" cannot carry approval, execution, reason, or settlement timestamps.';
        END IF;
    ELSIF NEW.status = 'approved' THEN
        IF NEW.gateway_decision_audit_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "approved" requires non-null "gateway_decision_audit_id".';
        END IF;
        IF NEW.approval_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "approved" requires non-null "approval_id".';
        END IF;
        IF NEW.transaction_id IS NOT NULL
           OR NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "approved" cannot carry transaction, reason, or settlement timestamps.';
        END IF;
    ELSIF NEW.status = 'executed' THEN
        IF NEW.gateway_decision_audit_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "executed" requires non-null "gateway_decision_audit_id".';
        END IF;
        IF NEW.approval_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "executed" requires non-null "approval_id".';
        END IF;
        IF NEW.transaction_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "executed" requires non-null "transaction_id".';
        END IF;
        IF NEW.executed_at IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "executed" requires non-null "executed_at".';
        END IF;
        IF NEW.reversed_at IS NOT NULL
           OR NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "executed" cannot carry reversal timestamp or rejection/failure/cancellation reasons.';
        END IF;
    ELSIF NEW.status = 'reversed' THEN
        IF NEW.gateway_decision_audit_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "gateway_decision_audit_id".';
        END IF;
        IF NEW.approval_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "approval_id".';
        END IF;
        IF NEW.transaction_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "transaction_id".';
        END IF;
        IF NEW.executed_at IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "executed_at".';
        END IF;
        IF NEW.reversed_at IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "reversed" requires non-null "reversed_at".';
        END IF;
        IF NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "reversed" cannot carry rejection, failure, or cancellation reasons.';
        END IF;
    ELSIF NEW.status = 'rejected' THEN
        IF NEW.rejection_reason IS NULL OR length(trim(NEW.rejection_reason)) = 0 THEN
            RAISE EXCEPTION 'Payment transition to "rejected" requires non-empty "rejection_reason".';
        END IF;
        IF NEW.approval_id IS NOT NULL
           OR NEW.transaction_id IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "rejected" cannot carry approval, transaction, failure/cancellation reason, or settlement timestamps.';
        END IF;
    ELSIF NEW.status = 'cancelled' THEN
        IF NEW.cancellation_reason IS NULL OR length(trim(NEW.cancellation_reason)) = 0 THEN
            RAISE EXCEPTION 'Payment transition to "cancelled" requires non-empty "cancellation_reason".';
        END IF;
        IF OLD.status = 'proposed'
           AND (NEW.gateway_decision_audit_id IS NOT NULL OR NEW.approval_id IS NOT NULL) THEN
            RAISE EXCEPTION 'Payment cancelled from "proposed" cannot carry gateway or approval linkage.';
        END IF;
        IF OLD.status = 'pending_review' AND NEW.approval_id IS NOT NULL THEN
            RAISE EXCEPTION 'Payment cancelled from "pending_review" cannot carry approval linkage.';
        END IF;
        IF OLD.status = 'gateway_approved' AND NEW.approval_id IS NOT NULL THEN
            RAISE EXCEPTION 'Payment cancelled from "gateway_approved" cannot carry approval linkage.';
        END IF;
        IF NEW.transaction_id IS NOT NULL
           OR NEW.rejection_reason IS NOT NULL
           OR NEW.failure_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "cancelled" cannot carry transaction, rejection/failure reason, or settlement timestamps.';
        END IF;
    ELSIF NEW.status = 'failed' THEN
        IF NEW.failure_reason IS NULL OR length(trim(NEW.failure_reason)) = 0 THEN
            RAISE EXCEPTION 'Payment transition to "failed" requires non-empty "failure_reason".';
        END IF;
        IF NEW.gateway_decision_audit_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "failed" requires non-null "gateway_decision_audit_id".';
        END IF;
        IF NEW.approval_id IS NULL THEN
            RAISE EXCEPTION 'Payment transition to "failed" requires non-null "approval_id".';
        END IF;
        IF NEW.rejection_reason IS NOT NULL
           OR NEW.cancellation_reason IS NOT NULL
           OR NEW.executed_at IS NOT NULL
           OR NEW.reversed_at IS NOT NULL THEN
            RAISE EXCEPTION 'Payment in status "failed" cannot carry rejection/cancellation reason or settlement timestamps.';
        END IF;
    END IF;

    RETURN NEW;
END;
$$;;

CREATE FUNCTION public.fn_payment_reservations_enforce_insert()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_acct public.accounts%ROWTYPE;
            v_pay public.payments%ROWTYPE;
            v_active_reserved numeric;
        BEGIN
            IF NEW.status IS DISTINCT FROM 'active' THEN
                RAISE EXCEPTION 'Invalid initial reservation status "%": new reservations must start in "active".',
                    NEW.status;
            END IF;

            IF NEW.released_at IS NOT NULL THEN
                RAISE EXCEPTION 'New reservation in status "active" cannot carry "released_at".';
            END IF;

            -- Serialize concurrent reservations per source account in canonical lock order
            -- (Account -> Payment) so direct SQL cannot race past balance_minor.
            SELECT *
            INTO v_acct
            FROM public.accounts
            WHERE id = NEW.source_account_id
            FOR UPDATE;

            IF NOT FOUND THEN
                -- Defer missing source_account_id to FK constraint (SQLSTATE 23503).
                RETURN NEW;
            END IF;

            IF v_acct.account_type <> 'operating' THEN
                RAISE EXCEPTION 'Reservation violation: source_account_id "%" must have account_type "operating" (found "%").',
                    v_acct.id, v_acct.account_type;
            END IF;

            IF v_acct.status <> 'active' THEN
                RAISE EXCEPTION 'Reservation violation: source_account_id "%" must be "active" (found "%").',
                    v_acct.id, v_acct.status;
            END IF;

            IF NEW.currency IS DISTINCT FROM v_acct.currency THEN
                RAISE EXCEPTION 'Reservation currency "%" must match source account currency "%".',
                    NEW.currency, v_acct.currency;
            END IF;

            SELECT *
            INTO v_pay
            FROM public.payments
            WHERE id = NEW.payment_id;

            IF NOT FOUND THEN
                -- Defer missing payment_id to FK constraint (SQLSTATE 23503).
                RETURN NEW;
            END IF;

            IF NEW.source_account_id IS DISTINCT FROM v_pay.source_account_id THEN
                RAISE EXCEPTION 'Reservation field "source_account_id" must match payment source_account_id.';
            END IF;
            IF NEW.amount_minor IS DISTINCT FROM v_pay.amount_minor THEN
                RAISE EXCEPTION 'Reservation field "amount_minor" must match payment amount_minor.';
            END IF;
            IF NEW.currency IS DISTINCT FROM v_pay.currency THEN
                RAISE EXCEPTION 'Reservation field "currency" must match payment currency.';
            END IF;

            SELECT COALESCE(SUM(amount_minor), 0)
            INTO v_active_reserved
            FROM public.payment_reservations
            WHERE source_account_id = NEW.source_account_id
              AND status = 'active';

            IF (v_active_reserved + NEW.amount_minor::numeric) > v_acct.balance_minor::numeric THEN
                RAISE EXCEPTION 'Reservation capacity violation: account "%" available balance (%) is insufficient for amount (%).',
                    v_acct.id, (v_acct.balance_minor::numeric - v_active_reserved), NEW.amount_minor;
            END IF;

            RETURN NEW;
        END;
        $$;;

CREATE TRIGGER trg_payment_reservations_enforce_insert
        BEFORE INSERT ON public.payment_reservations
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_reservations_enforce_insert();;

CREATE FUNCTION public.fn_payment_reservations_enforce_lifecycle()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            IF TG_OP = 'DELETE' THEN
                RAISE EXCEPTION 'Historical reservation violation on table "%": DELETE is forbidden.',
                    TG_TABLE_NAME;
            END IF;

            IF NEW.id IS DISTINCT FROM OLD.id THEN
                RAISE EXCEPTION 'Immutable reservation field "id" cannot be modified after insert.';
            END IF;
            IF NEW.payment_id IS DISTINCT FROM OLD.payment_id THEN
                RAISE EXCEPTION 'Immutable reservation field "payment_id" cannot be modified after insert.';
            END IF;
            IF NEW.source_account_id IS DISTINCT FROM OLD.source_account_id THEN
                RAISE EXCEPTION 'Immutable reservation field "source_account_id" cannot be modified after insert.';
            END IF;
            IF NEW.amount_minor IS DISTINCT FROM OLD.amount_minor THEN
                RAISE EXCEPTION 'Immutable reservation field "amount_minor" cannot be modified after insert.';
            END IF;
            IF NEW.currency IS DISTINCT FROM OLD.currency THEN
                RAISE EXCEPTION 'Immutable reservation field "currency" cannot be modified after insert.';
            END IF;
            IF NEW.created_at IS DISTINCT FROM OLD.created_at THEN
                RAISE EXCEPTION 'Immutable reservation field "created_at" cannot be modified after insert.';
            END IF;

            IF OLD.status NOT IN ('active', 'released', 'consumed') THEN
                RAISE EXCEPTION 'Invalid existing reservation status "%".', OLD.status;
            END IF;
            IF NEW.status NOT IN ('active', 'released', 'consumed') THEN
                RAISE EXCEPTION 'Invalid target reservation status "%".', NEW.status;
            END IF;

            IF OLD.status IN ('released', 'consumed') THEN
                IF NEW.status IS DISTINCT FROM OLD.status THEN
                    RAISE EXCEPTION 'Illegal reservation status transition from terminal state "%" to "%".',
                        OLD.status, NEW.status;
                END IF;
                RAISE EXCEPTION 'Reservation in terminal state "%" cannot be modified.',
                    OLD.status;
            END IF;

            IF NEW.status = 'released' THEN
                IF NEW.released_at IS NULL THEN
                    RAISE EXCEPTION 'Reservation transition to "released" requires non-null "released_at".';
                END IF;
            ELSE
                IF NEW.released_at IS NOT NULL THEN
                    RAISE EXCEPTION 'Reservation in status "%" cannot carry "released_at".',
                        NEW.status;
                END IF;
            END IF;

            RETURN NEW;
        END;
        $$;;

CREATE TRIGGER trg_payment_reservations_enforce_lifecycle
        BEFORE UPDATE OR DELETE ON public.payment_reservations
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_reservations_enforce_lifecycle();;

CREATE FUNCTION public.fn_payment_reservations_block_truncate()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            RAISE EXCEPTION 'Historical reservation violation on table "%": TRUNCATE is forbidden.',
                TG_TABLE_NAME;
        END;
        $$;;

CREATE TRIGGER trg_payment_reservations_block_truncate
        BEFORE TRUNCATE ON public.payment_reservations
        FOR EACH STATEMENT
        EXECUTE FUNCTION public.fn_payment_reservations_block_truncate();;

CREATE FUNCTION public.fn_validate_payment_reservation_consistency(
            p_payment_id uuid
        )
        RETURNS void
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        DECLARE
            v_pay public.payments%ROWTYPE;
            v_res public.payment_reservations%ROWTYPE;
            v_has_res boolean;
        BEGIN
            SELECT *
            INTO v_pay
            FROM public.payments
            WHERE id = p_payment_id;

            IF NOT FOUND THEN
                RETURN;
            END IF;

            SELECT *
            INTO v_res
            FROM public.payment_reservations
            WHERE payment_id = v_pay.id;

            v_has_res := FOUND;

            IF v_has_res THEN
                IF v_res.source_account_id IS DISTINCT FROM v_pay.source_account_id
                   OR v_res.amount_minor IS DISTINCT FROM v_pay.amount_minor
                   OR v_res.currency IS DISTINCT FROM v_pay.currency THEN
                    RAISE EXCEPTION 'Reservation consistency violation: reservation "%" does not match payment "%" terms.',
                        v_res.id, v_pay.id;
                END IF;
            END IF;

            IF v_pay.status = 'proposed' THEN
                IF v_has_res THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "proposed" cannot hold a reservation.',
                        v_pay.id;
                END IF;
            ELSIF v_pay.status IN ('pending_review', 'gateway_approved', 'approved') THEN
                IF NOT v_has_res THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires an "active" reservation.',
                        v_pay.id, v_pay.status;
                END IF;
                IF v_res.status IS DISTINCT FROM 'active' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires an "active" reservation (found "%").',
                        v_pay.id, v_pay.status, v_res.status;
                END IF;
            ELSIF v_pay.status IN ('executed', 'reversed') THEN
                IF NOT v_has_res THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires a "consumed" reservation.',
                        v_pay.id, v_pay.status;
                END IF;
                IF v_res.status IS DISTINCT FROM 'consumed' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "%" requires a "consumed" reservation (found "%").',
                        v_pay.id, v_pay.status, v_res.status;
                END IF;
            ELSIF v_pay.status IN ('rejected', 'cancelled') THEN
                IF v_has_res AND v_res.status IS DISTINCT FROM 'released' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in terminal status "%" requires reservation to be "released" (found "%").',
                        v_pay.id, v_pay.status, v_res.status;
                END IF;
            ELSIF v_pay.status = 'failed' THEN
                IF NOT v_has_res OR v_res.status IS DISTINCT FROM 'released' THEN
                    RAISE EXCEPTION 'Reservation consistency violation: payment "%" in status "failed" requires a "released" reservation.',
                        v_pay.id;
                END IF;
            END IF;
        END;
        $$;;

CREATE FUNCTION public.fn_payments_deferred_reconcile_reservation()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_payment_reservation_consistency(NEW.id);
            RETURN NULL;
        END;
        $$;;

CREATE CONSTRAINT TRIGGER trg_payments_reconcile_reservation
        AFTER INSERT OR UPDATE OF status
        ON public.payments
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payments_deferred_reconcile_reservation();;

CREATE FUNCTION public.fn_payment_reservations_deferred_reconcile_payment()
        RETURNS trigger
        LANGUAGE plpgsql
        SET search_path = pg_catalog, public
        AS $$
        BEGIN
            PERFORM public.fn_validate_payment_reservation_consistency(NEW.payment_id);
            RETURN NULL;
        END;
        $$;;

CREATE CONSTRAINT TRIGGER trg_payment_reservations_reconcile_payment
        AFTER INSERT OR UPDATE OF
            status,
            payment_id,
            source_account_id,
            amount_minor,
            currency
        ON public.payment_reservations
        DEFERRABLE INITIALLY DEFERRED
        FOR EACH ROW
        EXECUTE FUNCTION public.fn_payment_reservations_deferred_reconcile_payment();;

DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'finguard_bank_runtime') THEN
                EXECUTE 'REVOKE UPDATE, DELETE, TRUNCATE ON TABLE public.payment_reservations FROM finguard_bank_runtime';
                EXECUTE 'GRANT SELECT, INSERT ON TABLE public.payment_reservations TO finguard_bank_runtime';
                EXECUTE 'GRANT UPDATE (status, released_at) ON TABLE public.payment_reservations TO finguard_bank_runtime';
            END IF;
        END
        $$;;

UPDATE alembic_version SET version_num='0011_payment_review_and_reservations' WHERE alembic_version.version_num = '0010_beneficiary_allowlisted_at';

COMMIT;

