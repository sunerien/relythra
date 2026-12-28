package api

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/store"
)

type investigationDiagnosis = diagnosissnapshot.Result

func requireDiagnosisRequest(w http.ResponseWriter, r *http.Request) (string, bool) {
	if !requireGET(w, r) {
		return "", false
	}
	id, ok := requireID(w, r)
	if !ok {
		return "", false
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "diagnosis does not accept query parameters")
		return "", false
	}
	return id, true
}

func (handler *handler) historicalInputs(w http.ResponseWriter, r *http.Request) (string, store.CollectionDiagnosisInputs, bool) {
	id, ok := requireDiagnosisRequest(w, r)
	if !ok {
		return "", store.CollectionDiagnosisInputs{}, false
	}
	inputs, err := handler.reader.GetCollectionDiagnosis(r.Context(), id)
	if errors.Is(err, store.ErrDiagnosisVersionUnavailable) {
		writeError(w, r, http.StatusConflict, "diagnosis_version_unavailable", "saved diagnosis requires a different rule, threshold or proof policy version")
		return "", store.CollectionDiagnosisInputs{}, false
	}
	if err != nil {
		handler.writeStoreError(w, r, err)
		return "", store.CollectionDiagnosisInputs{}, false
	}
	return id, inputs, true
}

func (handler *handler) getDiagnosisReport(w http.ResponseWriter, r *http.Request) {
	id, inputs, ok := handler.historicalInputs(w, r)
	if !ok {
		return
	}
	report, err := diagnosissnapshot.ReplayReport(r.Context(), id, inputs)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	handler.writeData(w, r, http.StatusOK, struct {
		diagnosissnapshot.Report
		ReportID string `json:"report_id,omitempty"`
	}{report, inputs.ReportID})
}

func (handler *handler) replayInvestigationDiagnosis(w http.ResponseWriter, r *http.Request) {
	id, inputs, ok := handler.historicalInputs(w, r)
	if !ok {
		return
	}
	result, err := diagnosissnapshot.ReplayCollection(r.Context(), id, inputs)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	handler.writeData(w, r, http.StatusOK, result)
}

func (handler *handler) getInvestigationDiagnosis(w http.ResponseWriter, r *http.Request) {
	id, ok := requireDiagnosisRequest(w, r)
	if !ok {
		return
	}
	timeline, err := handler.reader.GetInvestigationTimeline(r.Context(), id, store.InvestigationTimelineFilter{}, diagnosissnapshot.EvidenceLimit, 0)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	response := investigationDiagnosis{
		InvestigationID:    id,
		EvidenceTotal:      timeline.Total,
		EvidenceLimit:      diagnosissnapshot.EvidenceLimit,
		EvidenceTruncated:  diagnosissnapshot.Truncated(timeline),
		DeploymentCoverage: timeline.DeploymentCoverage,
	}
	// A selected prefix cannot establish the absence of counterevidence.
	if response.EvidenceTruncated {
		response.AnalysisResult = diagnosis.IncompleteSnapshot()
		handler.writeData(w, r, http.StatusOK, response)
		return
	}
	registration, err := handler.reader.GetInvestigationContext(r.Context(), id)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	response.AnalysisResult, err = diagnosissnapshot.Analyze(r.Context(), id, registration, timeline)
	if err != nil {
		// Invalid stored input is a server failure, not a malformed client request.
		handler.writeStoreError(w, r, fmt.Errorf("analyze persisted investigation evidence: %w", err))
		return
	}
	handler.writeData(w, r, http.StatusOK, response)
}
