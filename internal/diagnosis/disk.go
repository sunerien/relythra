package diagnosis

import (
	"encoding/json"
	"sort"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
	"github.com/Weiki886/relythra/internal/datasource"
	"github.com/Weiki886/relythra/internal/domain"
)

// A missing or ambiguous reading cannot be interpreted as zero free bytes.
// Count corrections before checking quality, including a missing replacement.
func diskPressure(input AnalysisInput) (*Candidate, string) {
	scope := input.Scope
	if scope == nil || scope.InvestigationID != input.InvestigationID || !domain.IsID(scope.ProjectID) || !domain.IsID(scope.ServiceID) {
		return nil, ""
	}
	var metrics, logs []Evidence
	for _, item := range input.Evidence {
		if item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		q, _, _ := registeredTemplate(item)
		switch {
		case item.SourceType == "PROMETHEUS" && q.TemplateID == datasource.DiskCapacityTemplate:
			metrics = append(metrics, item)
		case item.SourceType == "LOKI" && q.TemplateID == datasource.DiskWritesTemplate:
			logs = append(logs, item)
		}
	}
	if len(metrics)+len(logs) == 0 {
		return nil, ""
	}
	if len(metrics) != 1 {
		return nil, "complete_disk_capacity_pair"
	}
	pair, ok := diskMeasurements(metrics[0], scope)
	if !ok {
		return nil, "complete_disk_capacity_pair"
	}
	readings := pair.Available.Samples
	last := len(readings) - 1
	exhausted := true
	for i := last - 2; i <= last; i++ {
		if readings[i].Value > pair.Capacity.Samples[i].Value/100 {
			return nil, ""
		}
		exhausted = exhausted && readings[i].Value == 0
	}
	host := pair.Available.Labels["host_id"]
	if len(logs) != 1 || !diskWriteFailures(logs[0], scope, host, readings[last-2].Timestamp, readings[last].Timestamp) {
		return nil, "multiple_services_reporting_enospc"
	}
	ids := []string{metrics[0].ID, logs[0].ID}
	sort.Strings(ids)
	c := &Candidate{EntityType: "HOST", EntityID: host, RuleID: RuleDiskCapacity, FaultType: ProofFaultDiskCapacity,
		SupportEvidenceIDs: ids, ContradictEvidenceIDs: []string{}, MissingRequirements: []string{}}
	if exhausted {
		c.diskZeroEvidenceID = metrics[0].ID
	} else {
		c.MissingRequirements = []string{"zero_available_bytes"}
	}
	return c, ""
}

func diskMeasurements(item Evidence, scope *ServiceScope) (prometheus.DiskPair, bool) {
	var meta struct {
		serviceMetricParameters
		Age     int `json:"disk_scrape_max_age_seconds"`
		Mapping int `json:"source_mapping_version"`
	}
	var summary struct {
		Series   []instanceSeries `json:"series"`
		Warnings []string         `json:"warnings"`
	}
	if item.Completeness != "COMPLETE" || item.IndependenceGroup != "prometheus:"+datasource.DiskCapacityTemplate+":v1" ||
		json.Unmarshal(item.QueryParameters, &meta) != nil || meta.TemplateVersion != 1 || meta.Mapping < 1 ||
		meta.Service != scope.ServiceSlug || meta.Environment != scope.Environment || meta.Unit != "bytes" ||
		meta.QueryType != datasource.QueryTypeRange || meta.Age != prometheus.HostScrapeMaxAgeSeconds ||
		json.Unmarshal(item.ValueSummary, &summary) != nil || len(summary.Warnings) != 0 || len(summary.Series) != 2 {
		return prometheus.DiskPair{}, false
	}
	step, err := time.ParseDuration(meta.Step)
	window := item.ObservedEnd.Sub(item.ObservedStart)
	if err != nil || step < prometheus.HostScrapeMaxAgeSeconds*time.Second || step > datasource.MaxQueryStep || step%time.Second != 0 ||
		window < 2*step || window > datasource.MaxQueryWindow {
		return prometheus.DiskPair{}, false
	}
	q := datasource.NormalizedQuery{TemplateID: meta.TemplateID, Service: meta.Service, Environment: meta.Environment, Start: item.ObservedStart, End: item.ObservedEnd, Step: step}
	series := make([]prometheus.Series, 2)
	for i, s := range summary.Series {
		if s.Labels["project"] != scope.ProjectSlug {
			return prometheus.DiskPair{}, false
		}
		series[i].Labels = s.Labels
		for _, p := range s.Samples {
			if p.Value == nil {
				return prometheus.DiskPair{}, false
			}
			series[i].Samples = append(series[i].Samples, prometheus.Sample{Timestamp: p.Timestamp, Value: *p.Value})
		}
	}
	return prometheus.DiskGrid(series, q, meta.QueryType)
}

// Only a dedicated projection of write failures can corroborate low bytes.
// Repeated lines or replicas of the investigated service do not count as peers.
func diskWriteFailures(item Evidence, scope *ServiceScope, host string, start, end time.Time) bool {
	var meta struct {
		Version int `json:"template_version"`
		Mapping int `json:"source_mapping_version"`
	}
	if item.Completeness != "COMPLETE" || item.IndependenceGroup != "loki:"+datasource.DiskWritesTemplate+":v1" ||
		json.Unmarshal(item.QueryParameters, &meta) != nil || meta.Version != 1 || meta.Mapping < 1 ||
		item.ObservedStart.Round(time.Millisecond).After(start) || item.ObservedEnd.Round(time.Millisecond).Before(end) ||
		item.ObservedEnd.Sub(item.ObservedStart) > datasource.MaxLokiQueryWindow {
		return false
	}
	q := datasource.NormalizedQuery{TemplateID: datasource.DiskWritesTemplate, Service: scope.ServiceSlug, Environment: scope.Environment}
	writers := map[string]string{}
	local, peer := false, false
	for _, e := range completeLokiPage(item) {
		labels, ok := datasource.DiskLabels(e.Labels, q)
		if !ok || labels["project"] != scope.ProjectSlug || e.OutsideTimeWindow || !inWindow(e.Timestamp, item.ObservedStart, item.ObservedEnd) ||
			e.Line.Source != "loki" || e.Line.Trust != "untrusted_data" || e.Line.Truncated || e.Line.Content != "write failed: ENOSPC" {
			return false
		}
		if labels["host_id"] != host || !inWindow(e.Timestamp, start, end) {
			continue
		}
		instance, service := labels["writer_instance"], labels["writer_service"]
		if previous, seen := writers[instance]; seen && previous != service {
			return false
		}
		writers[instance] = service
		if service == scope.ServiceSlug {
			local = true
		} else {
			peer = true
		}
	}
	return local && peer
}
