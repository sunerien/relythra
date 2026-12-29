-- +goose Up
-- A row declares a caller's outgoing set. No row means unknown, while a
-- registered caller with zero edges explicitly has no declared callees.
CREATE TABLE service_dependency_sets (
    project_id uuid NOT NULL,
    environment text NOT NULL CHECK (environment ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    caller_id uuid NOT NULL,
    PRIMARY KEY (project_id, environment, caller_id),
    FOREIGN KEY (caller_id, project_id) REFERENCES services(id, project_id) ON DELETE RESTRICT
);

CREATE TABLE service_dependencies (
    project_id uuid NOT NULL,
    environment text NOT NULL,
    caller_id uuid NOT NULL,
    callee_id uuid NOT NULL,
    PRIMARY KEY (project_id, environment, caller_id, callee_id),
    FOREIGN KEY (project_id, environment, caller_id)
        REFERENCES service_dependency_sets(project_id, environment, caller_id) ON DELETE RESTRICT,
    FOREIGN KEY (callee_id, project_id) REFERENCES services(id, project_id) ON DELETE RESTRICT
);

-- +goose Down
-- +goose StatementBegin
DO $$
BEGIN
    LOCK TABLE service_dependency_sets, service_dependencies IN ACCESS EXCLUSIVE MODE;
    IF EXISTS (SELECT 1 FROM service_dependency_sets) THEN
        RAISE EXCEPTION 'cannot discard registered service dependencies';
    END IF;
END;
$$;
-- +goose StatementEnd
DROP TABLE service_dependencies;
DROP TABLE service_dependency_sets;
