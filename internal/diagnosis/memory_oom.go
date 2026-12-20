package diagnosis

import (
	"strings"
	"time"

	"github.com/Weiki886/relythra/internal/connector/prometheus"
)

const oomEstimateWindow = 5 * time.Minute

const containerOOMTemplateID = "prometheus.runtime.container.oom_events.v1"

type memoryOOMWitness struct {
	evidenceIDs             []string
	windowStart, evaluation time.Time
}

// The fixed v1 query reports increase(...[5m]) over (t-5m, t]. Only the
// original metric can establish a positive estimate. Overlapping ranges and
// summaries derived from them do not constitute additional events or votes.
func (timeline *memoryTimeline) oomWitness() *memoryOOMWitness {
	if len(timeline.oomSnapshots) != 1 {
		return nil
	}
	oom := timeline.oomSnapshots[0]
	memory := timeline.memory
	step := runtimeMetricStep(memory)
	if oom.Completeness != memory.Completeness || runtimeMetricStep(oom) != step ||
		!oom.ObservedStart.Equal(memory.ObservedStart) || !oom.ObservedEnd.Equal(memory.ObservedEnd) {
		return nil
	}
	observation, ok := memoryTimingObservation(oom, timeline.metadata, timeline.containerID, containerOOMTemplateID)
	if !ok || strings.TrimSpace(observation.Measurement.SourceReference) == "" {
		return nil
	}
	samples, ok := orderedMemoryDeploymentSamples(oom, observation.Measurement.Samples)
	if !ok || !completeRuntimeGrid(oom, step, samples) {
		return nil
	}

	evaluation := firstOOMAfterGrowth(timeline.samples, samples, nil)
	if evaluation.IsZero() {
		return nil
	}
	return &memoryOOMWitness{
		evidenceIDs: uniqueSorted([]string{memory.ID, timeline.startID, oom.ID}),
		windowStart: evaluation.Add(-oomEstimateWindow), evaluation: evaluation,
	}
}

// Use the last three observations at or before the exclusive start. A
// two-minute step, for example, does not divide five minutes evenly.
// A host signal must match these exact points, not an earlier or later rise.
func firstOOMAfterGrowth(memory, estimates []prometheus.Sample, pressure *HostPressureWindow) time.Time {
	next := 0
	for _, sample := range estimates {
		if sample.Value <= 0 {
			continue
		}
		boundary := sample.Timestamp.Add(-oomEstimateWindow)
		for next < len(memory) && !memory[next].Timestamp.After(boundary) {
			next++
		}
		if next < 3 || !risingMemoryTriple(memory, next-1) {
			continue
		}
		if pressure != nil && (!pressure.Start.Equal(memory[next-3].Timestamp) ||
			!pressure.Middle.Equal(memory[next-2].Timestamp) || !pressure.End.Equal(memory[next-1].Timestamp)) {
			continue
		}
		return sample.Timestamp.UTC()
	}
	return time.Time{}
}
