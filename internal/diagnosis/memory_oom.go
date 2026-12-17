package diagnosis

import (
	"strings"
	"time"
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

	// The last three memory observations at or before the exclusive start
	// must be rising. The step need not divide five minutes evenly.
	next := 0
	for _, sample := range samples {
		if sample.Value <= 0 {
			continue
		}
		boundary := sample.Timestamp.Add(-oomEstimateWindow)
		for next < len(timeline.samples) && !timeline.samples[next].Timestamp.After(boundary) {
			next++
		}
		if next >= 3 && risingMemoryTriple(timeline.samples, next-1) {
			return &memoryOOMWitness{
				evidenceIDs: uniqueSorted([]string{memory.ID, timeline.startID, oom.ID}),
				windowStart: boundary.UTC(), evaluation: sample.Timestamp.UTC(),
			}
		}
	}
	return nil
}
