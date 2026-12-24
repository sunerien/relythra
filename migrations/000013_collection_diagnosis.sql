-- +goose Up
-- NULL preserves legacy and lease-only completions without inventing history.
ALTER TABLE investigation_collection_jobs ADD COLUMN diagnosis_snapshot jsonb;

-- +goose StatementBegin
CREATE FUNCTION guard_collection_diagnosis() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    snapshot jsonb;
    refs jsonb;
    matched integer;
BEGIN
    IF TG_OP <> 'INSERT' AND OLD.diagnosis_snapshot IS NOT NULL THEN
        RAISE EXCEPTION 'immutable collection diagnosis' USING ERRCODE = '23001';
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    snapshot := NEW.diagnosis_snapshot;
    IF snapshot IS NULL THEN
        RETURN NEW;
    END IF;
    refs := snapshot->'input_evidence';
    IF TG_OP <> 'UPDATE' OR OLD.status <> 'RUNNING' OR NEW.status <> 'COMPLETED'
        OR OLD.investigation_id <> NEW.investigation_id OR OLD.id <> NEW.id
        OR snapshot->>'investigation_id' IS DISTINCT FROM NEW.investigation_id::text
        OR jsonb_typeof(refs) IS DISTINCT FROM 'array' OR jsonb_array_length(refs) > 100 THEN
        RAISE EXCEPTION 'invalid collection diagnosis completion';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM investigations i
        JOIN incidents inc ON inc.id = i.incident_id
        JOIN projects p ON p.id = inc.project_id
        JOIN services s ON s.id = i.service_id AND s.project_id = p.id
        WHERE i.id = NEW.investigation_id
          AND i.status = CASE snapshot->>'status'
              WHEN 'CANDIDATES_FOUND' THEN 'COMPLETED'
              WHEN 'INCONCLUSIVE' THEN 'INSUFFICIENT_EVIDENCE'
          END
          AND p.id::text = snapshot->>'project_id' AND p.slug = snapshot->>'project_slug'
          AND s.id::text = snapshot->>'service_id' AND s.slug = snapshot->>'service_slug'
          AND i.environment = snapshot->>'environment'
    ) THEN
        RAISE EXCEPTION 'collection diagnosis does not match investigation';
    END IF;

    -- Late evidence may already exist. Check membership against the immutable
    -- records, never replace the analyzed inputs with a new timeline query.
    SELECT count(DISTINCT e.id) INTO matched
    FROM jsonb_array_elements(refs) AS input(ref)
    JOIN evidence e ON e.id = (ref->>'evidence_id')::uuid AND e.investigation_id = NEW.investigation_id
    WHERE (ref->'runtime_mapping_version') IS NOT DISTINCT FROM CASE
        WHEN e.source_type = 'RUNTIME' AND e.entity_type = 'HOST'
            AND jsonb_typeof(e.query_parameters->'mapping_version') = 'number'
            AND e.query_parameters->'mapping_version' > '0'::jsonb
        THEN e.query_parameters->'mapping_version'
    END;
    IF matched <> jsonb_array_length(refs) THEN
        RAISE EXCEPTION 'collection diagnosis evidence mismatch';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd

CREATE TRIGGER collection_diagnosis_guard
BEFORE INSERT OR UPDATE OR DELETE ON investigation_collection_jobs
FOR EACH ROW EXECUTE FUNCTION guard_collection_diagnosis();

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    LOCK TABLE investigation_collection_jobs IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM investigation_collection_jobs WHERE diagnosis_snapshot IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot drop immutable collection diagnosis';
    END IF;
END;
$$;
-- +goose StatementEnd
DROP TRIGGER collection_diagnosis_guard ON investigation_collection_jobs;
DROP FUNCTION guard_collection_diagnosis();
ALTER TABLE investigation_collection_jobs DROP COLUMN diagnosis_snapshot;
