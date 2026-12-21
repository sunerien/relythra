package diagnosis

import (
	"slices"
	"time"
)

// HostHeapGrowth records the complete in-window sequence for one observer.
// Stream labels and the original application log stay in Evidence.
type HostHeapGrowth struct {
	ContainerID string           `json:"container_id"`
	EvidenceID  string           `json:"evidence_id"`
	Samples     []HostHeapSample `json:"samples"`
}

type HostHeapSample struct {
	ObservedAt       time.Time `json:"observed_at"`
	HeapObjectsBytes uint64    `json:"heap_objects_bytes"`
}

// Assign ties to the later pressure point. Distinguish both sides of
// the window so a time correction cannot silently add or remove a log.
func (w HostPressureWindow) heapPhase(at time.Time) int {
	switch {
	case at.Before(w.Start):
		return -1
	case at.Before(w.Start.Add(w.Middle.Sub(w.Start) / 2)):
		return 0
	case at.Before(w.Middle.Add(w.End.Sub(w.Middle) / 2)):
		return 1
	case !at.After(w.End):
		return 2
	default:
		return 3
	}
}

// Losing timing support must not discard independently observed heap growth.
func hostHeapGrowth(items map[string]Evidence, scope ServiceScope, memory *hostContainerSnapshot,
	id, host string, pressure HostPressureWindow, containerStart float64, bounds *HostClockAlignment,
) (*HostHeapGrowth, *HostClockAlignment) {
	binding, ok := uniqueReadinessBindings(memory.summary)[id]
	if !ok {
		return nil, nil
	}
	page, entries := alignedHostLogPage(items, scope, memory, "loki.service.heap_samples.v1")
	growth := &HostHeapGrowth{ContainerID: id, EvidenceID: page.ID}
	var observer time.Time
	var covered [3]bool
	for _, entry := range entries {
		if entry.Labels["host"] != host || entry.Labels["container"] != binding.Container {
			continue
		}
		phase := pressure.heapPhase(entry.Timestamp)
		if bounds != nil {
			early, late := bounds.timeRange(entry.Timestamp)
			if pressure.heapPhase(early) != phase || pressure.heapPhase(late) != phase {
				bounds = nil
			}
		}
		if phase < 0 || phase > 2 {
			continue
		}
		covered[phase] = true
		var started time.Time
		sample := HostHeapSample{ObservedAt: entry.Timestamp.UTC()}
		if entry.Labels["release"] != binding.Release || !decodeHostEvent(entry, scope, "heap sample", map[string]any{
			"observer_started_at": &started, "heap_objects_bytes": &sample.HeapObjectsBytes,
		}) || sample.HeapObjectsBytes == 0 || started.IsZero() || started.After(pressure.Start) || unixSeconds(started) < containerStart ||
			!observer.IsZero() && !started.Equal(observer) {
			return nil, nil
		}
		observer = started
		growth.Samples = append(growth.Samples, sample)
	}
	if !covered[0] || !covered[1] || !covered[2] {
		return nil, nil
	}
	if bounds != nil {
		early, late := bounds.timeRange(observer)
		if unixSeconds(early) < containerStart || late.After(pressure.Start) {
			bounds = nil
		}
	}
	samples := growth.Samples
	slices.SortFunc(samples, func(a, b HostHeapSample) int { return a.ObservedAt.Compare(b.ObservedAt) })
	for i := 1; i < len(samples); i++ {
		previous, sample := samples[i-1], samples[i]
		if sample.ObservedAt.Equal(previous.ObservedAt) || sample.HeapObjectsBytes <= previous.HeapObjectsBytes {
			return nil, nil
		}
		if bounds != nil {
			_, latest := bounds.timeRange(previous.ObservedAt)
			earliest, _ := bounds.timeRange(sample.ObservedAt)
			if !earliest.After(latest) {
				bounds = nil
			}
		}
	}
	return growth, bounds
}
