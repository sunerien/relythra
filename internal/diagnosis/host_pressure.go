package diagnosis

import (
	"encoding/json"
	"fmt"
	"math"
	"sort"
	"strings"
	"time"
)

// HostPressureWindow identifies the shared evaluation points of the three
// host trends. The scrape address stays internal to witness selection.
type HostPressureWindow struct {
	Start  time.Time `json:"start"`
	Middle time.Time `json:"middle"`
	End    time.Time `json:"end"`
}

type hostPressurePoint struct {
	instance string
	window   HostPressureWindow
}

type hostMetricTrend struct {
	item   matchedEvidence
	points []hostPressurePoint
}

func hostPressurePoints(item Evidence, metadata queryMetadata) ([]hostPressurePoint, error) {
	var summary runtimeSummary
	if err := json.Unmarshal(item.ValueSummary, &summary); err != nil {
		return nil, fmt.Errorf("%w: decode host runtime Evidence summary", ErrInvalidInput)
	}
	hostID := *item.EntityID
	if (metadata.HostID != "" && metadata.HostID != hostID) || !explicitMemorySampleValues(item) {
		return nil, nil
	}
	// Historical Evidence omitted the step. Never treat a malformed step
	// as legacy or interpret a hole in the declared grid as adjacency.
	var params struct {
		Step json.RawMessage `json:"step"`
	}
	if json.Unmarshal(item.QueryParameters, &params) != nil {
		return nil, ErrInvalidInput
	}
	step := runtimeMetricStep(item)
	if params.Step != nil && step == 0 {
		return nil, nil
	}

	// Do not select an arbitrary correction when a usable instance is
	// repeated. Anonymous observations are only comparable in legacy data.
	instances := make(map[string]*runtimeMeasurementObservation)
	for i := range summary.Measurements {
		obs := &summary.Measurements[i]
		m := obs.Measurement
		if obs.EntityType != "HOST" || obs.EntityID != hostID || obs.HostID != hostID || obs.ClockSkew ||
			(obs.Stale != nil && *obs.Stale) || m.Empty || m.Partial || m.Stale ||
			strings.TrimSpace(obs.Instance) != obs.Instance || strings.ContainsAny(obs.Instance, "\x00\r\n") {
			continue
		}
		if _, seen := instances[obs.Instance]; seen {
			instances[obs.Instance] = nil
			continue
		}
		instances[obs.Instance] = obs
	}
	var points []hostPressurePoint
	for instance, obs := range instances {
		if obs == nil || instance == "" && (step != 0 || len(instances) != 1) {
			continue
		}
		samples := obs.Measurement.Samples
		sort.Slice(samples, func(i, j int) bool { return samples[i].Timestamp.Before(samples[j].Timestamp) })
		duplicate := false
		for i, s := range samples {
			if s.Timestamp.IsZero() || s.Timestamp.Before(item.ObservedStart) || s.Timestamp.After(item.ObservedEnd) ||
				math.IsNaN(s.Value) || math.IsInf(s.Value, 0) || s.Value < 0 {
				return nil, fmt.Errorf("%w: invalid host resource sample", ErrInvalidInput)
			}
			if i > 0 && s.Timestamp.Equal(samples[i-1].Timestamp) {
				duplicate = true
			}
		}
		if duplicate {
			continue
		}
		for i := 2; i < len(samples); i++ {
			a, b, c := samples[i-2], samples[i-1], samples[i]
			interval := b.Timestamp.Sub(a.Timestamp)
			if interval != c.Timestamp.Sub(b.Timestamp) || step != 0 && (interval != step || a.Timestamp.Sub(item.ObservedStart)%step != 0) {
				continue
			}
			if hostResourceTrend(metadata.TemplateID, a.Value, b.Value, c.Value) {
				points = append(points, hostPressurePoint{
					instance: instance,
					window:   HostPressureWindow{Start: a.Timestamp.UTC(), Middle: b.Timestamp.UTC(), End: c.Timestamp.UTC()},
				})
			}
		}
	}
	return points, nil
}

func selectHostResourceWitness(trends map[string][]hostMetricTrend) hostResourceWitnessSelection {
	// For each instance and exact triple, the best record per metric also
	// maximizes completeness of the combined witness. Break ties by ID.
	templates := [3]string{hostCPUtemplateID, hostMemoryTemplateID, hostLoadTemplateID}
	byPoint := make(map[hostPressurePoint][3]*matchedEvidence)
	for i, template := range templates {
		for j := range trends[template] {
			trend := &trends[template][j]
			for _, point := range trend.points {
				set := byPoint[point]
				old := set[i]
				if old == nil || (trend.item.complete && !old.complete) ||
					(trend.item.complete == old.complete && trend.item.evidence.ID < old.evidence.ID) {
					set[i] = &trend.item
					byPoint[point] = set
				}
			}
		}
	}
	var selected *hostResourceWitness
	for point, set := range byPoint {
		if set[0] == nil || set[1] == nil || set[2] == nil {
			continue
		}
		candidate := hostResourceWitness{window: point.window}
		for i, item := range set {
			candidate.items[i] = *item
			if item.complete {
				candidate.complete++
			}
		}
		if selected == nil || hostResourceWitnessLess(candidate, *selected) {
			selected = &candidate
		}
	}
	if selected != nil {
		return hostResourceWitnessSelection{witness: selected}
	}
	return hostResourceWitnessSelection{missing: hostPressureGaps(trends, templates)}
}

// Keep the existing per-metric overlap diagnostics. A shared observation
// window alone cannot establish concurrent trends.
func hostPressureGaps(trends map[string][]hostMetricTrend, templates [3]string) []string {
	missing := make(map[string]struct{})
	for _, cpu := range trends[hostCPUtemplateID] {
		for _, memory := range trends[hostMemoryTemplateID] {
			for _, load := range trends[hostLoadTemplateID] {
				start := maxTime(cpu.item.evidence.ObservedStart, maxTime(memory.item.evidence.ObservedStart, load.item.evidence.ObservedStart))
				end := minTime(cpu.item.evidence.ObservedEnd, minTime(memory.item.evidence.ObservedEnd, load.item.evidence.ObservedEnd))
				if end.Before(start) {
					missing["host_resource_observation_overlap"] = struct{}{}
					continue
				}
				overlap := true
				for i, trend := range [3]hostMetricTrend{cpu, memory, load} {
					if !trend.inWindow(start, end) {
						missing[hostMetricRequirement(templates[i])+"_trend_in_overlap"] = struct{}{}
						overlap = false
					}
				}
				if overlap {
					missing["aligned_host_resource_samples"] = struct{}{}
				}
			}
		}
	}
	return sortedKeys(missing)
}

func (trend hostMetricTrend) inWindow(start, end time.Time) bool {
	for _, point := range trend.points {
		if !point.window.Start.Before(start) && !point.window.End.After(end) {
			return true
		}
	}
	return false
}
