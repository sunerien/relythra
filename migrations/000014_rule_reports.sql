-- +goose Up
-- Legacy reports retain their original shape. The existing reports trigger
-- prevents changing or removing a completed rule report.
ALTER TABLE reports ADD COLUMN rule_report jsonb
    CHECK (rule_report IS NULL OR (
        jsonb_typeof(rule_report) = 'object'
        AND rule_report->>'investigation_id' IS NOT DISTINCT FROM investigation_id::text
        AND rule_report->'timeline' IS NOT DISTINCT FROM timeline
        AND rule_report->>'summary' IS NOT DISTINCT FROM summary
    ));

-- +goose StatementBegin
CREATE FUNCTION guard_source_mapping_versions() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM jsonb_array_elements(NEW.diagnosis_snapshot->'input_evidence') AS input(ref)
        JOIN evidence e ON e.id = (ref->>'evidence_id')::uuid
        WHERE (ref->'source_mapping_version') IS DISTINCT FROM
              CASE WHEN e.source_type IN ('GITHUB','PROMETHEUS','LOKI','RUNTIME')
                   THEN e.query_parameters->'source_mapping_version' END
           OR (ref->>'source_mapping_type') IS DISTINCT FROM
              CASE WHEN ref ? 'source_mapping_version' THEN
                   CASE WHEN e.source_type='RUNTIME' THEN e.query_parameters->>'underlying_source'
                        ELSE e.source_type END END
    ) THEN
        RAISE EXCEPTION 'source mapping version mismatch';
    END IF;
    RETURN NEW;
END;
$$;
-- +goose StatementEnd
CREATE TRIGGER source_mapping_version_guard
BEFORE UPDATE OF diagnosis_snapshot ON investigation_collection_jobs
FOR EACH ROW WHEN (NEW.diagnosis_snapshot IS NOT NULL)
EXECUTE FUNCTION guard_source_mapping_versions();

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    LOCK TABLE reports IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM reports WHERE rule_report IS NOT NULL) THEN
        RAISE EXCEPTION 'cannot drop immutable rule reports';
    END IF;
END;
$$;
-- +goose StatementEnd
DROP TRIGGER source_mapping_version_guard ON investigation_collection_jobs;
DROP FUNCTION guard_source_mapping_versions();
ALTER TABLE reports DROP COLUMN rule_report;
