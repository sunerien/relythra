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

func hostHeapGrowth(items map[string]Evidence, scope ServiceScope, memory *hostContainerSnapshot, id, host string, pressure HostPressureWindow, containerStart float64) *HostHeapGrowth {
	binding, ok := uniqueReadinessBindings(memory.summary)[id]
	if !ok {
		return nil
	}
	page, entries := alignedHostLogPage(items, scope, memory, "loki.service.heap_samples.v1")
	growth := &HostHeapGrowth{ContainerID: id, EvidenceID: page.ID}
	var observer time.Time
	for _, entry := range entries {
		if entry.Labels["host"] != host || entry.Labels["container"] != binding.Container || !inWindow(entry.Timestamp, pressure.Start, pressure.End) {
			continue
		}
		var started time.Time
		sample := HostHeapSample{ObservedAt: entry.Timestamp.UTC()}
		if entry.Labels["release"] != binding.Release || !decodeHostEvent(entry, scope, "heap sample", map[string]any{
			"observer_started_at": &started, "heap_objects_bytes": &sample.HeapObjectsBytes,
		}) || sample.HeapObjectsBytes == 0 || started.IsZero() || started.After(pressure.Start) || unixSeconds(started) < containerStart ||
			!observer.IsZero() && !started.Equal(observer) {
			return nil
		}
		observer = started
		growth.Samples = append(growth.Samples, sample)
	}
	// Probes are asynchronous. Require coverage of all three pressure
	// points, assigning ties at the midpoints to the later point.
	middle := pressure.Start.Add(pressure.Middle.Sub(pressure.Start) / 2)
	last := pressure.Middle.Add(pressure.End.Sub(pressure.Middle) / 2)
	samples := growth.Samples
	slices.SortFunc(samples, func(a, b HostHeapSample) int { return a.ObservedAt.Compare(b.ObservedAt) })
	if len(samples) < 3 || !samples[0].ObservedAt.Before(middle) || samples[len(samples)-1].ObservedAt.Before(last) {
		return nil
	}
	coveredMiddle := false
	for i := 1; i < len(samples); i++ {
		if samples[i].ObservedAt.Equal(samples[i-1].ObservedAt) || samples[i].HeapObjectsBytes <= samples[i-1].HeapObjectsBytes {
			return nil
		}
		if !samples[i].ObservedAt.Before(middle) && samples[i].ObservedAt.Before(last) {
			coveredMiddle = true
		}
	}
	if !coveredMiddle {
		return nil
	}
	return growth
}
