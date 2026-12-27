package api

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/Weiki886/relythra/internal/store"
)

func (handler *handler) listInvestigations(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	filter, ok := parseInvestigationListFilter(r.URL.RawQuery)
	if !ok {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "investigation list query is invalid")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := handler.reader.ListInvestigations(ctx, filter)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	handler.writeData(w, r, http.StatusOK, result)
}

func parseInvestigationListFilter(raw string) (store.InvestigationListFilter, bool) {
	filter := store.InvestigationListFilter{Limit: 20}
	values, err := url.ParseQuery(raw)
	if err != nil {
		return filter, false
	}
	for key, v := range values {
		if len(v) != 1 || v[0] == "" {
			return filter, false
		}
		switch key {
		case "status":
			filter.Status = v[0]
		case "severity":
			filter.Severity = v[0]
		case "service":
			filter.Service = v[0]
		case "before":
			filter.Before = v[0]
		case "limit":
			filter.Limit, err = strconv.Atoi(v[0])
			if err != nil || strconv.Itoa(filter.Limit) != v[0] {
				return filter, false
			}
		default:
			return filter, false
		}
	}
	return filter, filter.Valid()
}

func (handler *handler) getInvestigationContext(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id, ok := requireID(w, r)
	if !ok {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "investigation context does not accept query parameters")
		return
	}
	result, err := handler.reader.GetInvestigationContext(r.Context(), id)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	handler.writeData(w, r, http.StatusOK, result)
}

func (handler *handler) getEvidenceSummary(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id, ok := requireID(w, r)
	if !ok {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "evidence summary does not accept query parameters")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	summary, err := handler.reader.GetEvidenceSummary(ctx, id)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	handler.writeData(w, r, http.StatusOK, summary)
}

func (handler *handler) getNotificationStatus(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id, ok := requireID(w, r)
	if !ok {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "notification status does not accept query parameters")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := handler.reader.GetNotificationStatus(ctx, id)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	handler.writeData(w, r, http.StatusOK, result)
}

func (handler *handler) getAgentActivity(w http.ResponseWriter, r *http.Request) {
	if !requireGET(w, r) {
		return
	}
	id, ok := requireID(w, r)
	if !ok {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		writeError(w, r, http.StatusBadRequest, "invalid_request", "agent activity does not accept query parameters")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	result, err := handler.reader.GetInvestigationActivity(ctx, id)
	if err != nil {
		handler.writeStoreError(w, r, err)
		return
	}
	handler.writeData(w, r, http.StatusOK, result)
}
