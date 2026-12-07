-- +goose Up
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enforce_investigation_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    terminal_statuses constant text[] := ARRAY['COMPLETED', 'INSUFFICIENT_EVIDENCE', 'FAILED'];
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'RECEIVED' THEN
            RAISE EXCEPTION 'investigation must start in RECEIVED'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.status = ANY(terminal_statuses) THEN
        RAISE EXCEPTION 'terminal investigation cannot be modified or deleted'
            USING ERRCODE = '23001';
    END IF;

    IF NEW.status = OLD.status THEN
        RETURN NEW;
    END IF;

    IF NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'investigation version must advance by one on transition'
            USING ERRCODE = '40001';
    END IF;

    IF NOT (
        (OLD.status = 'RECEIVED' AND NEW.status IN ('MATCHED', 'FAILED'))
        OR (OLD.status = 'MATCHED' AND NEW.status IN ('COLLECTING', 'FAILED'))
        OR (OLD.status = 'COLLECTING' AND NEW.status IN ('HYPOTHESIZING', 'FAILED'))
        OR (OLD.status = 'HYPOTHESIZING' AND NEW.status IN ('VERIFYING', 'FAILED'))
        OR (OLD.status = 'VERIFYING' AND NEW.status IN ('COMPLETED', 'INSUFFICIENT_EVIDENCE', 'FAILED'))
    ) THEN
        RAISE EXCEPTION 'invalid investigation transition from % to %', OLD.status, NEW.status
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION enforce_investigation_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    terminal_statuses constant text[] := ARRAY['COMPLETED', 'INSUFFICIENT_EVIDENCE', 'FAILED'];
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.status <> 'RECEIVED' THEN
            RAISE EXCEPTION 'investigation must start in RECEIVED'
                USING ERRCODE = '23514';
        END IF;
        RETURN NEW;
    END IF;

    IF OLD.status = ANY(terminal_statuses) THEN
        RAISE EXCEPTION 'terminal investigation cannot be modified or deleted'
            USING ERRCODE = '23001';
    END IF;

    IF NEW.status = OLD.status THEN
        RETURN NEW;
    END IF;

    IF NEW.version <> OLD.version + 1 THEN
        RAISE EXCEPTION 'investigation version must advance by one on transition'
            USING ERRCODE = '40001';
    END IF;

    IF NOT (
        (OLD.status = 'RECEIVED' AND NEW.status = 'MATCHED')
        OR (OLD.status = 'MATCHED' AND NEW.status = 'COLLECTING')
        OR (OLD.status = 'COLLECTING' AND NEW.status = 'HYPOTHESIZING')
        OR (OLD.status = 'HYPOTHESIZING' AND NEW.status = 'VERIFYING')
        OR (OLD.status = 'VERIFYING' AND NEW.status IN ('COMPLETED', 'INSUFFICIENT_EVIDENCE', 'FAILED'))
    ) THEN
        RAISE EXCEPTION 'invalid investigation transition from % to %', OLD.status, NEW.status
            USING ERRCODE = '23514';
    END IF;

    RETURN NEW;
END;
$$;
-- +goose StatementEnd
