package api

import (
	"fmt"
	"net/http"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/diagnosissnapshot"
	"github.com/Weiki886/relythra/internal/store"
)

type investigationDiagnosis = diagnosissnapshot.Result

func (handler *handler) getInvestigationDiagnosis(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id, ok := requireID(w, r)
	if !ok {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "diagnosis does not accept query parameters")
		return
	}
	timeline, err := handler.reader.GetInvestigationTimeline(r.Context(), id, store.InvestigationTimelineFilter{}, diagnosissnapshot.EvidenceLimit, 0)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	response := investigationDiagnosis{
		InvestigationID:   id,
		EvidenceTotal:     timeline.Total,
		EvidenceLimit:     diagnosissnapshot.EvidenceLimit,
		EvidenceTruncated: diagnosissnapshot.Truncated(timeline),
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
