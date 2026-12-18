package diagnosis

// This checks observed service traffic. Container load distribution and spikes
// hidden by the fixed template's five-minute rate window remain unknown.
func memoryTrafficProofEvidenceIDs(witness *memoryDeploymentWitness, items map[string]Evidence, scope ServiceScope) []string {
	samples := witness.samples
	grid := completeServiceMetric(items, scope, serviceRequestRateTemplateID, "requests_per_second", "route")
	if grid == nil {
		return nil
	}
	traffic, step := grid.item, grid.step
	for index, sample := range samples {
		if sample.Timestamp.Before(traffic.ObservedStart) || sample.Timestamp.After(traffic.ObservedEnd) ||
			sample.Timestamp.Sub(traffic.ObservedStart)%step != 0 || index > 0 && sample.Timestamp.Sub(samples[index-1].Timestamp) < step {
			return nil
		}
	}
	memoryStart, memoryEnd := samples[0].Timestamp, samples[len(samples)-1].Timestamp
	growthAt := memoryEnd
	for _, sample := range samples {
		if sample.Value > samples[0].Value {
			growthAt = sample.Timestamp
			break
		}
	}
	for _, rates := range grid.series {
		baseline := 0.0
		baselinePoints := 0
		for _, rate := range rates {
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
