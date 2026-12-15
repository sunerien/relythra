package diagnosis

import (
	"encoding/json"
	"time"

	"github.com/Weiki886/relythra/internal/datasource"
)

const serviceRequestRateTemplateID = "prometheus.service.request_rate.v1"

type memoryTrafficParameters struct {
	TemplateID      string `json:"template_id"`
	TemplateVersion int    `json:"template_version"`
	Service         string `json:"service"`
	Environment     string `json:"environment"`
	QueryType       string `json:"query_type"`
	Unit            string `json:"unit"`
	Step            string `json:"step"`
}

// This checks observed service traffic. Container load distribution and spikes
// hidden by the fixed template's five-minute rate window remain unknown.
func memoryTrafficProofEvidenceIDs(candidate Candidate, items map[string]Evidence, scope *ServiceScope, investigationID string) []string {
	if len(memoryDeploymentProofEvidenceIDs(candidate, items, scope, investigationID)) == 0 {
		return nil
	}
	memory := items[candidate.SupportEvidenceIDs[0]]
	var metadata queryMetadata
	if json.Unmarshal(memory.QueryParameters, &metadata) != nil {
		return nil
	}
	observation, ok := memoryDeploymentObservation(memory, metadata, candidate.EntityID, "prometheus.runtime.container.memory.v1")
	if !ok {
		return nil
	}
	samples, ok := orderedMemoryDeploymentSamples(memory, observation.Measurement.Samples)
	if !ok {
		return nil
	}

	matches := []Evidence{}
	var parameters memoryTrafficParameters
	for _, item := range items {
		if item.SourceType != "PROMETHEUS" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		var query memoryTrafficParameters
		if json.Unmarshal(item.QueryParameters, &query) != nil {
			return nil
		}
		if query.TemplateID != serviceRequestRateTemplateID {
			continue
		}
		// An unscoped snapshot may be a correction for this environment. Do not
		// discard it before deciding whether the traffic witness is unique.
		if query.Service == "" || query.Environment == "" {
			return nil
		}
		if query.Environment != scope.Environment {
			continue
		}
		if query.Service != scope.ServiceSlug {
			return nil
		}
		matches = append(matches, item)
		parameters = query
	}
	if len(matches) != 1 {
		return nil
	}
	traffic := matches[0]
	query := parameters
	step, err := time.ParseDuration(query.Step)
	if err != nil || step < datasource.MinQueryStep || step > datasource.MaxQueryStep || step%time.Second != 0 ||
		query.TemplateVersion != 1 || query.QueryType != datasource.QueryTypeRange || query.Unit != "requests_per_second" ||
		traffic.Completeness != "COMPLETE" || traffic.IndependenceGroup != "prometheus:"+serviceRequestRateTemplateID+":v1" ||
		traffic.ObservedEnd.Sub(traffic.ObservedStart) > datasource.MaxQueryWindow {
		return nil
	}
	for index, sample := range samples {
		if sample.Timestamp.Before(traffic.ObservedStart) || sample.Timestamp.After(traffic.ObservedEnd) ||
			sample.Timestamp.Sub(traffic.ObservedStart)%step != 0 || index > 0 && sample.Timestamp.Sub(samples[index-1].Timestamp) < step {
			return nil
		}
	}
	var summary struct {
		prometheusSummary
		Warnings []string `json:"warnings"`
	}
	if json.Unmarshal(traffic.ValueSummary, &summary) != nil || len(summary.Warnings) > 0 ||
		len(summary.Series) == 0 || len(summary.Series) > datasource.MaxQueryMaxSeries {
		return nil
	}
	expectedPoints := int(traffic.ObservedEnd.Sub(traffic.ObservedStart)/step) + 1
	if expectedPoints*len(summary.Series) > datasource.MaxQueryTotalPoints {
		return nil
	}
	memoryStart, memoryEnd := samples[0].Timestamp, samples[len(samples)-1].Timestamp
	growthAt := memoryEnd
	for _, sample := range samples {
		if sample.Value > samples[0].Value {
			growthAt = sample.Timestamp
			break
		}
	}
	routes := map[string]bool{}
	for _, series := range summary.Series {
		route := series.Labels["route"]
		if len(series.Labels) != 1 || route == "" || routes[route] {
			return nil
		}
		routes[route] = true
		rates, ok := orderedMemoryDeploymentSamples(traffic, series.Samples)
		if !ok || len(rates) != expectedPoints {
			return nil
		}
		baseline := 0.0
		baselinePoints := 0
		for index, rate := range rates {
			if !rate.Timestamp.Equal(traffic.ObservedStart.Add(time.Duration(index) * step)) {
				return nil
			}
			if rate.Timestamp.Before(memoryStart) || rate.Timestamp.After(memoryEnd) {
				continue
			}
			if rate.Timestamp.Before(growthAt) {
				if baselinePoints == 0 {
					baseline = rate.Value
				}
				if rate.Value != baseline {
					return nil
				}
				baselinePoints++
			} else if rate.Value > baseline {
				return nil
			}
		}
		if baselinePoints < 3 {
			return nil
		}
	}
	return []string{traffic.ID}
}
