package diagnosis

import "time"

// Counterevidence can come from any matched rise. A positive control must
// instead cover one unambiguous rise and every event on the complete page.
func slowQueryControlIDs(pair latencyLogEvidencePair, matched map[time.Time]bool, db, service, rates *serviceMetricGrid,
	items map[string]Evidence, metrics map[queryMetadata][]Evidence, instances instanceMetrics, scope ServiceScope) []string {
	if len(matched) != 1 || len(db.series) != 1 || len(service.series) != 1 || rates == nil || len(rates.series) != 1 || !db.alignedWith(rates) {
		return nil
	}
	target := controlledSlowQueryRise(pair, matched, db, items, scope)
	if target == nil {
		return nil
	}
	i := int(target.first.Sub(db.item.ObservedStart) / db.step)
	for route := range service.series {
		traffic := rates.series[route]
		if len(traffic) == 0 || traffic[i+2].Value <= 0 || traffic[i+1].Value > traffic[i].Value || traffic[i+2].Value > traffic[i+1].Value {
			return nil
		}
	}
	host := alignedSlowQueryHost(target.hostID, db, metrics, scope)
	if !host.control(i) {
		return nil
	}
	ids := instances.databaseControlIDs(*target, i, db, scope)
	if len(ids) == 0 {
		return nil
	}
	return uniqueSorted(append(ids, rates.item.ID, host.cpu.evidenceID, host.load.evidenceID, host.available.evidenceID))
}

func controlledSlowQueryRise(pair latencyLogEvidencePair, matched map[time.Time]bool, db *serviceMetricGrid,
	items map[string]Evidence, scope ServiceScope) *slowQueryRise {
	log := items[pair.logID]
	if !log.ObservedStart.Equal(db.item.ObservedStart) || !log.ObservedEnd.Equal(db.item.ObservedEnd) {
		return nil
	}
	for _, item := range items {
		if item.ID == log.ID || item.SourceType != "LOKI" || item.EntityType != "SERVICE" || item.EntityID == nil || *item.EntityID != scope.ServiceID {
			continue
		}
		if q, _, _ := registeredTemplate(item); q.TemplateID == slowQueryTemplateID {
			return nil
		}
	}
	page := completeLokiPage(log)
	var target slowQueryRise
	count := 0
	for _, rise := range pair.rises {
		if !matched[rise.first.UTC()] {
			continue
		}
		if !rise.scoped || rise.fingerprint == "" || rise.hostID == "" || rise.container == "" || rise.release == "" {
			return nil
		}
		if count > 0 && (target.hostID != rise.hostID || target.container != rise.container || target.release != rise.release || target.fingerprint != rise.fingerprint) {
			return nil
		}
		target = rise
		count++
	}
	// One operation and one matching triplet imply at most one rise per entry.
	if count == 0 || count != len(page) {
		return nil
	}
	return &target
}

func (instances instanceMetrics) databaseControlIDs(target slowQueryRise, i int, db *serviceMetricGrid, scope ServiceScope) []string {
	var ids []string
	for _, signal := range []struct {
		template, unit string
		items          []Evidence
	}{
		{poolWaitsTemplateID, "waits", instances.poolWaits},
		{lockWaitsTemplateID, "waits", instances.lockWaits},
		{ioWaitsTemplateID, "waits", instances.ioWaits},
		{cpuPressureTemplateID, "percent", instances.cpuPressure},
		{ioPressureTemplateID, "percent", instances.ioPressure},
	} {
		item, ok := alignedInstanceMetric(db.item, &scope, signal.items, signal.template, signal.unit)
		if !ok {
			return nil
		}
		validate := validWaitSeries
		if signal.unit == "percent" {
			validate = validPressureSeries
		}
		byInstance := indexSlowQueryInstances(item, db, scope, validate)
		series, ok := byInstance[instanceKey{target.hostID, target.container}]
		if !ok || len(byInstance) != 1 || series.Labels["release"] != target.release {
			return nil
		}
		a, b, c := *series.Samples[i].Value, *series.Samples[i+1].Value, *series.Samples[i+2].Value
		if signal.unit == "waits" {
			if a != b || b != c {
				return nil
			}
		} else if a >= databasePressureThreshold || b > a || c > b {
			return nil
		}
		ids = append(ids, item.ID)
	}
	return ids
}

// Flat but already busy hosts cannot clear the alternative. These conservative
// demo bounds are sufficient only for the sampled control, not a health check.
func (host *slowQueryHost) control(i int) bool {
	if host == nil || !host.complete {
		return false
	}
	cpu, load, available := host.cpu.samples, host.load.samples, host.available.samples
	for j := i; j < i+3; j++ {
		if cpu[j].Value >= 1 || load[j].Value >= 1 || available[j].Value < 1<<30 {
			return false
		}
		if j > i && (cpu[j].Value > cpu[j-1].Value || load[j].Value > load[j-1].Value || available[j].Value < available[j-1].Value) {
			return false
		}
	}
	return true
}
