package diagnosis

import "time"

// A log can identify the application host, but not the database server.
// Bind each host to its own qualifying events before looking for pressure.
func slowQueryHostPressureIDs(rises []slowQueryRise, matched map[time.Time]bool, grid *serviceMetricGrid, metrics map[queryMetadata][]Evidence, scope ServiceScope) []string {
	starts := map[string]map[time.Time]bool{}
	for _, rise := range rises {
		at := rise.first.UTC()
		if !rise.scoped || rise.hostID == "" || !matched[at] {
			continue
		}
		if starts[rise.hostID] == nil {
			starts[rise.hostID] = map[time.Time]bool{}
		}
		starts[rise.hostID][at] = true
	}
	var ids []string
	for host, times := range starts {
		ids = append(ids, concurrentHostPressure(host, times, grid, metrics, scope)...)
	}
	return uniqueSorted(ids)
}

type slowQueryHost struct {
	cpu, available, load *hostMetricCurve
	complete             bool
}

func alignedSlowQueryHost(host string, grid *serviceMetricGrid, metrics map[queryMetadata][]Evidence, scope ServiceScope) *slowQueryHost {
	// Loki carries no mapping version. Never pick a preferred version or
	// correction when the same host and service have multiple snapshots.
	var metadata queryMetadata
	var anchor Evidence
	for query, items := range metrics {
		if query.HostID != host || query.Service != scope.ServiceSlug || query.Environment != scope.Environment {
			continue
		}
		switch query.TemplateID {
		case hostCPUtemplateID, hostLoadTemplateID, hostMemoryTemplateID:
		default:
			continue
		}
		if len(items) != 1 || query.Runtime != "docker-compose" || query.UnderlyingSource != "PROMETHEUS" || query.MappingVersion < 1 ||
			metadata.MappingVersion != 0 && query.MappingVersion != metadata.MappingVersion {
			return nil
		}
		metadata = query
		if query.TemplateID == hostCPUtemplateID {
			anchor = items[0]
		}
	}
	if anchor.ID == "" || !anchor.ObservedStart.Equal(grid.item.ObservedStart) || !anchor.ObservedEnd.Equal(grid.item.ObservedEnd) || runtimeMetricStep(anchor) != grid.step {
		return nil
	}
	cpu := alignedHostMetric(anchor, metadata, metrics, hostCPUtemplateID)
	available := alignedHostMetric(anchor, metadata, metrics, hostMemoryTemplateID)
	load := alignedHostMetric(anchor, metadata, metrics, hostLoadTemplateID)
	if cpu == nil || available == nil || load == nil || cpu.controlInstance == "" || cpu.controlInstance != available.controlInstance || cpu.controlInstance != load.controlInstance {
		return nil
	}
	// alignedHostMetric requires every control series to have the same
	// completeness as the anchor. Only counterevidence may use a partial batch.
	return &slowQueryHost{cpu: cpu, available: available, load: load, complete: anchor.Completeness == "COMPLETE"}
}

func concurrentHostPressure(host string, times map[time.Time]bool, grid *serviceMetricGrid, metrics map[queryMetadata][]Evidence, scope ServiceScope) []string {
	curves := alignedSlowQueryHost(host, grid, metrics, scope)
	if curves == nil {
		return nil
	}
	cpu, available, load := curves.cpu, curves.available, curves.load
	for i := 2; i < len(cpu.samples); i++ {
		if !times[cpu.samples[i-2].Timestamp.UTC()] {
			continue
		}
		if risingTriplet(cpu.samples[i-2:i+1]) && risingTriplet(load.samples[i-2:i+1]) &&
			hostResourceTrend(hostMemoryTemplateID, available.samples[i-2].Value, available.samples[i-1].Value, available.samples[i].Value) {
			return []string{cpu.evidenceID, available.evidenceID, load.evidenceID}
		}
	}
	return nil
}
