package prometheus

import "strconv"

// ContainerScrapeMaxAgeSeconds is exclusive at each evaluation time.
const ContainerScrapeMaxAgeSeconds = 15

func isContainerGrid(template string) bool {
	switch template {
	case "prometheus.runtime.container.memory.v1", "prometheus.runtime.container.oom_events.v1", "prometheus.runtime.container.start_time.v1":
		return true
	}
	return false
}

func containerExpression(raw string, oom bool) string {
	value, members := raw, raw
	if oom {
		// increase can outlive the current series. Require the same counter
		// near both ends and reject competing histories anywhere in [5m].
		value = "increase(" + raw + "[5m]) and present_over_time(" + raw + "[15s] offset 285s)"
		members = "present_over_time(" + raw + "[5m])"
	}
	// Match on the full label set before projecting exporter identity.
	// Count before filtering so a fresh series cannot hide a stale duplicate.
	const key = "(id, host_id)"
	return "max by (id, host_id, instance) (" + value +
		" and (timestamp(" + raw + ") > time() - " + strconv.Itoa(ContainerScrapeMaxAgeSeconds) + ")" +
		" and (timestamp(" + raw + ") <= time()))" +
		" and on " + key + " (count by " + key + " (" + members + ") == 1)"
}
