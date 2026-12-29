package store

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/security/redact"
)

type GrafanaAlertInput struct {
	ProjectSlug        string
	ServiceSlug        string
	Environment        string
	Fingerprint        string
	FingerprintVersion string
	Status             string
	Severity           string
	Summary            string
	StartsAt           time.Time
	EndsAt             *time.Time
	Labels             json.RawMessage
	Annotations        json.RawMessage
	RedactedPayload    json.RawMessage
	SourceReference    string
	SourceTimezone     string
	SourceTimeText     string
}

type GrafanaAlertResult struct {
	DeploymentMatch *DeploymentMatch `json:"deployment_match,omitempty"`
	Alert           Alert            `json:"alert"`
	IncidentID      string           `json:"incident_id"`
	InvestigationID string           `json:"investigation_id,omitempty"`
	MatchState      string           `json:"match_state"`
	Created         bool             `json:"created"`
	Duplicate       bool             `json:"duplicate"`
	DeploymentCount int              `json:"deployment_count"`
}

type GrafanaAlertRepository interface {
	ClaimDeploymentWebhookSignature(context.Context, []byte, time.Time) (bool, error)
	IngestGrafanaAlerts(context.Context, []GrafanaAlertInput, string, *redact.Filter) ([]GrafanaAlertResult, error)
	RemapGrafanaAlert(context.Context, string, int64, string, string, *redact.Filter) (GrafanaAlertResult, error)
}

func (repository *Postgres) RemapGrafanaAlert(
	ctx context.Context,
	alertID string,
	expectedVersion int64,
	serviceID string,
	environment string,
	filter *redact.Filter,
) (GrafanaAlertResult, error) {
	return repository.remapGrafanaAlert(ctx, alertID, expectedVersion, serviceID, environment, filter, nil)
}

func (repository *Postgres) remapGrafanaAlert(
	ctx context.Context,
	alertID string,
	expectedVersion int64,
	serviceID, environment string,
	filter *redact.Filter,
	confirmation *pendingConfirmation,
) (GrafanaAlertResult, error) {
	if filter == nil {
		return GrafanaAlertResult{}, redact.ErrUnsafeOutput
	}
	if !domain.IsID(alertID) || !domain.IsID(serviceID) || expectedVersion < 1 || !validGrafanaEnvironment(environment) {
		return GrafanaAlertResult{}, ErrInvalidInput
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("begin Grafana alert remapping: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	alert, err := scanAlert(tx.QueryRowContext(ctx, `SELECT `+alertColumns+` FROM alerts WHERE id = $1 FOR UPDATE`, alertID))
	if errors.Is(err, sql.ErrNoRows) {
		return GrafanaAlertResult{}, ErrNotFound
	}
	if err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("read Grafana alert for remapping: %w", err)
	}
	if alert.EventVersion != expectedVersion {
		return GrafanaAlertResult{}, ErrConflict
	}
	if confirmation != nil {
		if err := confirmation.lockIncident(ctx, tx, alertID); err != nil {
			return GrafanaAlertResult{}, err
		}
	}
	var projectID string
	if err := tx.QueryRowContext(ctx, `
		SELECT project_id::text FROM services WHERE id = $1 AND project_id = $2 AND deleted_at IS NULL FOR SHARE
	`, serviceID, alert.ProjectID).Scan(&projectID); errors.Is(err, sql.ErrNoRows) {
		return GrafanaAlertResult{}, ErrInvalidInput
	} else if err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("validate remapped service: %w", err)
	}
	updated, err := scanAlert(tx.QueryRowContext(ctx, `
		UPDATE alerts SET service_id = $2, environment = $3, event_version = event_version + 1,
			labels = jsonb_set(labels, '{mapping_status}', '"MATCHED"'::jsonb, true)
		WHERE id = $1 RETURNING `+alertColumns,
		alertID, serviceID, environment))
	if err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("update Grafana alert mapping: %w", err)
	}
	var incidentID string
	if err := tx.QueryRowContext(ctx, `
		UPDATE incidents SET service_id = $2, environment = $3,
			labels = jsonb_set(labels, '{mapping_status}', '"MATCHED"'::jsonb, true)
		WHERE alert_id = $1 RETURNING id::text
	`, alertID, serviceID, environment).Scan(&incidentID); err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("update remapped Grafana incident: %w", err)
	}
	result := GrafanaAlertResult{Alert: updated, IncidentID: incidentID, MatchState: "MATCHED"}
	var investigationID string
	var investigationStatus string
	var investigationAttempt int
	var investigationServiceID string
	var investigationEnvironment string
	err = tx.QueryRowContext(ctx, `
		SELECT id::text, status, attempt, service_id::text, environment
		FROM investigations
		WHERE incident_id = $1
		ORDER BY attempt DESC
		LIMIT 1
		FOR UPDATE
	`, incidentID).Scan(&investigationID, &investigationStatus, &investigationAttempt, &investigationServiceID, &investigationEnvironment)
	if confirmation != nil && err == nil {
		return GrafanaAlertResult{}, ErrConflict
	}
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
		if updated.Status == "FIRING" {
			investigationID, err = createGrafanaRemapInvestigationTx(ctx, tx, incidentID, serviceID, environment, 1)
		}
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("resolve remapped Grafana investigation: %w", err)
		}
	} else if err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("read remapped Grafana investigation: %w", err)
	} else if isTerminalInvestigationStatus(investigationStatus) {
		// Investigation history is immutable. A still-firing alert needs a fresh
		// attempt only when its mapping actually changes; a resolved alert needs
		// no new work.
		investigationMappingMatches := investigationServiceID == serviceID && investigationEnvironment == environment
		if !investigationMappingMatches {
			investigationID = ""
		}
		if !investigationMappingMatches && updated.Status == "FIRING" {
			investigationID, err = createGrafanaRemapInvestigationTx(ctx, tx, incidentID, serviceID, environment, investigationAttempt+1)
			if err != nil {
				return GrafanaAlertResult{}, fmt.Errorf("create remapped Grafana investigation attempt: %w", err)
			}
		}
	}
	if investigationID != "" {
		// Newly inserted attempts already have this owner. A second UPDATE
		// would also append a redundant RECEIVED transition audit.
		if investigationStatus != "" && !isTerminalInvestigationStatus(investigationStatus) {
			if _, err := tx.ExecContext(ctx, `UPDATE investigations SET service_id=$2, environment=$3 WHERE id=$1`, investigationID, serviceID, environment); err != nil {
				return GrafanaAlertResult{}, fmt.Errorf("update remapped Grafana investigation ownership: %w", err)
			}
		}
		result.InvestigationID = investigationID
		if updated.Status == "FIRING" {
			if err := enqueueInvestigationCollectionJobTx(ctx, tx, investigationID); err != nil {
				return GrafanaAlertResult{}, fmt.Errorf("enqueue remapped Grafana investigation collection: %w", err)
			}
		}
		if _, _, err := persistGrafanaAlertEvidenceTx(ctx, tx, updated.ID, GrafanaAlertEvidenceContext{
			InvestigationID: investigationID,
			CollectedAt:     time.Now().UTC(),
		}, filter); err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("persist Grafana alert evidence after remapping: %w", err)
		}
	}
	if updated.Status == "FIRING" {
		result.DeploymentMatch, err = repository.linkGrafanaDeploymentsTx(ctx, tx, updated.ProjectID, incidentID, investigationID, serviceID, environment, updated.StartsAt)
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("link remapped deployment candidates: %w", err)
		}
		result.DeploymentCount = result.DeploymentMatch.Selected
		if err := persistGrafanaDeploymentCandidateEvidenceTx(ctx, tx, investigationID, time.Now().UTC(), filter); err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("persist deployment candidate evidence after Grafana remapping: %w", err)
		}
	}
	if confirmation != nil {
		if err := confirmation.record(ctx, tx, filter, result); err != nil {
			return GrafanaAlertResult{}, err
		}
	}
	if err := tx.Commit(); err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("commit Grafana alert remapping: %w", err)
	}
	return result, nil
}

func createGrafanaRemapInvestigationTx(ctx context.Context, tx *sql.Tx, incidentID, serviceID, environment string, attempt int) (string, error) {
	var investigationID string
	err := tx.QueryRowContext(ctx, `
		INSERT INTO investigations (incident_id, service_id, environment, attempt)
		VALUES ($1, $2, $3, $4) RETURNING id::text
	`, incidentID, serviceID, environment, attempt).Scan(&investigationID)
	if err != nil {
		return "", err
	}
	// The investigations_audit_transition trigger records RECEIVED on insert.
	return investigationID, nil
}

func isTerminalInvestigationStatus(status string) bool {
	switch domain.InvestigationStatus(status) {
	case domain.InvestigationCompleted, domain.InvestigationInsufficientEvidence, domain.InvestigationFailed:
		return true
	default:
		return false
	}
}

func (repository *Postgres) IngestGrafanaAlerts(
	ctx context.Context,
	inputs []GrafanaAlertInput,
	requestID string,
	filter *redact.Filter,
) ([]GrafanaAlertResult, error) {
	if filter == nil {
		return nil, redact.ErrUnsafeOutput
	}
	if len(inputs) == 0 || len(inputs) > 100 || !validRequestID(requestID) {
		return nil, ErrInvalidInput
	}
	tx, err := repository.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("begin Grafana alert ingestion: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	results := make([]GrafanaAlertResult, 0, len(inputs))
	for _, input := range inputs {
		result, err := repository.ingestOneGrafanaAlert(ctx, tx, input, requestID, filter)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
	}
	if err := tx.Commit(); err != nil {
		return nil, fmt.Errorf("commit Grafana alert ingestion: %w", err)
	}
	return results, nil
}

func (repository *Postgres) ingestOneGrafanaAlert(
	ctx context.Context,
	tx *sql.Tx,
	input GrafanaAlertInput,
	requestID string,
	filter *redact.Filter,
) (GrafanaAlertResult, error) {
	if strings.TrimSpace(input.ProjectSlug) == "" || strings.TrimSpace(input.Fingerprint) == "" ||
		strings.TrimSpace(input.Summary) == "" || input.StartsAt.IsZero() ||
		(input.Status != "FIRING" && input.Status != "RESOLVED") {
		return GrafanaAlertResult{}, ErrInvalidInput
	}
	var projectID string
	if err := tx.QueryRowContext(ctx, `
		SELECT id::text FROM projects WHERE slug = $1 AND deleted_at IS NULL
	`, input.ProjectSlug).Scan(&projectID); errors.Is(err, sql.ErrNoRows) {
		return GrafanaAlertResult{}, ErrNotFound
	} else if err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("resolve Grafana project: %w", err)
	}
	serviceID := ""
	environment := ""
	matched := false
	if input.ServiceSlug != "" && input.Environment != "" && validGrafanaEnvironment(input.Environment) {
		err := tx.QueryRowContext(ctx, `
			SELECT id::text FROM services WHERE project_id = $1 AND slug = $2 AND deleted_at IS NULL
		`, projectID, input.ServiceSlug).Scan(&serviceID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return GrafanaAlertResult{}, fmt.Errorf("resolve Grafana service: %w", err)
		}
		matched = err == nil
		if matched {
			environment = input.Environment
		}
	}
	labels, err := normalizedJSON(input.Labels, `{}`)
	if err != nil {
		return GrafanaAlertResult{}, err
	}
	annotations, err := normalizedJSON(input.Annotations, `{}`)
	if err != nil {
		return GrafanaAlertResult{}, err
	}
	payload, err := normalizedJSON(input.RedactedPayload, `{}`)
	if err != nil {
		return GrafanaAlertResult{}, err
	}
	payloadHashValue := sha256.Sum256(payload)
	payloadHash := hex.EncodeToString(payloadHashValue[:])
	startedAt := domain.NormalizeTime(input.StartsAt)
	lockKey := projectID + ":" + input.Fingerprint
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, lockKey); err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("lock Grafana fingerprint window: %w", err)
	}
	// Older versions moved starts_at on retries but retained the original key.
	// Prefer that exact identity even if its saved start has left the window.
	idempotencyKey := "grafana:" + input.Fingerprint + ":" + startedAt.Format(time.RFC3339Nano)
	alert, err := scanAlert(tx.QueryRowContext(ctx, `
		SELECT `+alertColumns+` FROM alerts
		WHERE project_id = $1 AND fingerprint = $2
		  AND (idempotency_key = $4 OR
		       starts_at BETWEEN $3::timestamptz - interval '5 minutes' AND $3::timestamptz + interval '5 minutes')
		ORDER BY (idempotency_key = $4) DESC, abs(extract(epoch FROM starts_at - $3::timestamptz)), starts_at
		LIMIT 1 FOR UPDATE
	`, projectID, input.Fingerprint, startedAt, idempotencyKey))
	created := errors.Is(err, sql.ErrNoRows)
	if err != nil && !created {
		return GrafanaAlertResult{}, fmt.Errorf("find Grafana alert fingerprint window: %w", err)
	}
	// Resolution is terminal for this occurrence. Under the fingerprint and
	// row locks, retries can append a delivery but must not change ownership,
	// end times, evidence, or collection work.
	resolvedReplay := !created && alert.Status == "RESOLVED"
	keepManualMapping := false
	if created {
		alert, err = scanAlert(tx.QueryRowContext(ctx, `
			INSERT INTO alerts (
				project_id, service_id, environment, fingerprint, fingerprint_version, idempotency_key, status,
				severity, summary, starts_at, ends_at, labels, annotations, redacted_payload,
				source_reference, source_timezone, source_time_text
			) VALUES ($1, NULLIF($2, '')::uuid, NULLIF($3, ''), $4, $5, $6, $7, $8, $9,
				$10, $11, $12::jsonb, $13::jsonb, $14::jsonb, $15, NULLIF($16, ''), NULLIF($17, ''))
			RETURNING `+alertColumns,
			projectID, serviceID, environment, input.Fingerprint, input.FingerprintVersion, idempotencyKey,
			input.Status, input.Severity, input.Summary, startedAt, normalizeOptionalTime(input.EndsAt),
			string(labels), string(annotations), string(payload), input.SourceReference,
			input.SourceTimezone, input.SourceTimeText,
		))
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("create Grafana alert: %w", err)
		}
	} else if !resolvedReplay {
		// A retry can now match a newly registered service. Keep the
		// confirmed owner for identical labels and record the delivery's
		// own match state separately. Changed labels follow normal ingestion.
		keepManualMapping = alert.EventVersion > 1 && alert.ServiceID != nil && alert.Environment != nil && sameRemappedLabels(alert.Labels, labels)
		if keepManualMapping {
			serviceID, environment = *alert.ServiceID, *alert.Environment
			labels = alert.Labels
		}
		// Invalidate pending queue snapshots on redelivery, even when only
		// the operator-visible labels have changed.
		// Keep the occurrence start and its source timestamp together. Each
		// delivery still retains its own redacted payload in alert_deliveries.
		alert, err = scanAlert(tx.QueryRowContext(ctx, `
			UPDATE alerts SET service_id = NULLIF($2, '')::uuid, environment = NULLIF($3, ''),
				event_version = event_version + CASE WHEN service_id IS NULL THEN 1 ELSE 0 END,
				status = $4, severity = $5, summary = $6, ends_at = $7,
				labels = $8::jsonb, annotations = $9::jsonb, redacted_payload = $10::jsonb,
				source_reference = $11
			WHERE id = $1
			RETURNING `+alertColumns,
			alert.ID, serviceID, environment, input.Status, input.Severity, input.Summary,
			normalizeOptionalTime(input.EndsAt), string(labels), string(annotations), string(payload),
			input.SourceReference,
		))
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("update Grafana alert state: %w", err)
		}
	}
	alertID := alert.ID
	var incidentID string
	err = tx.QueryRowContext(ctx, `SELECT id::text FROM incidents WHERE alert_id = $1`, alertID).Scan(&incidentID)
	if errors.Is(err, sql.ErrNoRows) && !resolvedReplay {
		incidentStatus := "OPEN"
		var endedAt any
		if input.Status == "RESOLVED" {
			incidentStatus = "RESOLVED"
			endedAt = normalizeOptionalTime(input.EndsAt)
			if endedAt == nil {
				endedAt = time.Now().UTC()
			}
		}
		err = tx.QueryRowContext(ctx, `
			INSERT INTO incidents (project_id, alert_id, service_id, status, severity, summary, environment, started_at, ended_at, labels)
			VALUES ($1, $2, NULLIF($3, '')::uuid, $4, $5, $6, NULLIF($7, ''), $8, $9, $10::jsonb)
			RETURNING id::text
		`, projectID, alertID, serviceID, incidentStatus, input.Severity, input.Summary, environment,
			alert.StartsAt, endedAt, string(labels)).Scan(&incidentID)
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("create Grafana incident: %w", err)
		}
	} else if err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("resolve Grafana incident: %w", err)
	} else if !resolvedReplay {
		incidentStatus := "OPEN"
		var endedAt any
		if input.Status == "RESOLVED" {
			incidentStatus = "RESOLVED"
			endedAt = normalizeOptionalTime(input.EndsAt)
			if endedAt == nil {
				endedAt = time.Now().UTC()
			}
		}
		if _, err := tx.ExecContext(ctx, `
			UPDATE incidents SET service_id = NULLIF($2, '')::uuid, environment = NULLIF($3, ''),
				status = $4, severity = $5, summary = $6, ended_at = $7, labels = $8::jsonb
			WHERE id = $1
		`, incidentID, serviceID, environment, incidentStatus, input.Severity, input.Summary, endedAt, string(labels)); err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("update Grafana incident: %w", err)
		}
	}
	matchState := "MATCHED"
	if !matched {
		matchState = "NEEDS_MAPPING"
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO alert_deliveries (
			project_id, alert_id, request_id, delivery_status, mapping_status, payload_hash, redacted_payload, received_at
		) VALUES ($1, $2, $3, $4, $5, $6, $7::jsonb, now())
	`, projectID, alertID, requestID, input.Status, matchState, payloadHash, string(payload)); err != nil {
		return GrafanaAlertResult{}, fmt.Errorf("record Grafana alert delivery: %w", err)
	}
	result := GrafanaAlertResult{Alert: alert, IncidentID: incidentID, MatchState: "NEEDS_MAPPING", Created: created, Duplicate: !created}
	// Report the stored mapping even if the incoming labels predate a remap.
	if alert.ServiceID != nil && alert.Environment != nil {
		result.MatchState = "MATCHED"
		var investigationID string
		var investigationServiceID string
		var investigationEnvironment string
		err := tx.QueryRowContext(ctx, `
			SELECT id::text, service_id::text, environment
			FROM investigations WHERE incident_id = $1 ORDER BY attempt DESC LIMIT 1
		`, incidentID).Scan(&investigationID, &investigationServiceID, &investigationEnvironment)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return GrafanaAlertResult{}, fmt.Errorf("read Grafana investigation: %w", err)
		}
		if err == nil && investigationServiceID == *alert.ServiceID && investigationEnvironment == *alert.Environment {
			result.InvestigationID = investigationID
		}
	}
	if resolvedReplay {
		return result, nil
	}
	if matched && !keepManualMapping && input.Status == "FIRING" {
		var investigationID string
		var investigationServiceID string
		var investigationEnvironment string
		var investigationAttempt int
		err := tx.QueryRowContext(ctx, `
			SELECT id::text, service_id::text, environment, attempt
			FROM investigations WHERE incident_id = $1 ORDER BY attempt DESC LIMIT 1 FOR UPDATE
		`, incidentID).Scan(&investigationID, &investigationServiceID, &investigationEnvironment, &investigationAttempt)
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
			investigationID, err = createGrafanaRemapInvestigationTx(ctx, tx, incidentID, serviceID, environment, 1)
		} else if err == nil && (investigationServiceID != serviceID || investigationEnvironment != environment) {
			investigationID, err = createGrafanaRemapInvestigationTx(ctx, tx, incidentID, serviceID, environment, investigationAttempt+1)
		}
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("select Grafana investigation: %w", err)
		}
		result.InvestigationID = investigationID
		if err := enqueueInvestigationCollectionJobTx(ctx, tx, investigationID); err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("enqueue Grafana investigation collection: %w", err)
		}
		result.DeploymentMatch, err = repository.linkGrafanaDeploymentsTx(ctx, tx, projectID, incidentID, investigationID, serviceID, environment, alert.StartsAt)
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("link Grafana deployment candidates: %w", err)
		}
		result.DeploymentCount = result.DeploymentMatch.Selected
	}
	if result.InvestigationID != "" {
		collectedAt := time.Now().UTC()
		_, _, err := persistGrafanaAlertEvidenceTx(ctx, tx, result.Alert.ID, GrafanaAlertEvidenceContext{
			InvestigationID: result.InvestigationID,
			CollectedAt:     collectedAt,
		}, filter)
		if err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("persist Grafana alert evidence during ingestion: %w", err)
		}
		if err := persistGrafanaDeploymentCandidateEvidenceTx(ctx, tx, result.InvestigationID, collectedAt, filter); err != nil {
			return GrafanaAlertResult{}, fmt.Errorf("persist deployment candidate evidence during Grafana ingestion: %w", err)
		}
	}
	return result, nil
}

func sameRemappedLabels(stored, incoming json.RawMessage) bool {
	var a, b map[string]string
	if json.Unmarshal(stored, &a) != nil || json.Unmarshal(incoming, &b) != nil || a["mapping_status"] != "MATCHED" {
		return false
	}
	delete(a, "mapping_status")
	delete(b, "mapping_status")
	return maps.Equal(a, b)
}

func enqueueInvestigationCollectionJobTx(ctx context.Context, tx *sql.Tx, investigationID string) error {
	if !domain.IsID(investigationID) {
		return ErrInvalidInput
	}
	_, err := tx.ExecContext(ctx, `
		INSERT INTO investigation_collection_jobs (investigation_id)
		VALUES ($1)
		ON CONFLICT (investigation_id) DO NOTHING
	`, investigationID)
	return err
}

func validRequestID(value string) bool {
	if len(value) == 0 || len(value) > 128 {
		return false
	}
	for _, character := range value {
		if !(character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || strings.ContainsRune("._:-", character)) {
			return false
		}
	}
	return true
}

func validGrafanaEnvironment(value string) bool {
	if len(value) == 0 || len(value) > 32 || !(value[0] >= 'a' && value[0] <= 'z' || value[0] >= '0' && value[0] <= '9') {
		return false
	}
	for _, character := range value {
		if !(character >= 'a' && character <= 'z' || character >= '0' && character <= '9' || character == '-') {
			return false
		}
	}
	return true
}
