package prometheus

import (
	"math"
	"strconv"

	"github.com/Weiki886/relythra/internal/datasource"
)

// Lookback must not pair an old value with a fresh scrape, or a freshly
// scraped exporter cache with a stale measurement. Check both raw clocks.
func diskExpression(selector string) string {
	const scope = "(project, service, env, host_id, instance, mount_id)"
	labels := selector + `,job="relythra-disk",mount_id="` + datasource.DiskMountID + `"`
	raw := "relythra_filesystem_bytes{" + labels + `,kind=~"available|capacity"}`
	observed := "relythra_filesystem_observed_timestamp_seconds{" + labels + "}"
	scraped := "timestamp(" + observed + ")"
	fresh := observed + " > time() - " + strconv.Itoa(HostScrapeMaxAgeSeconds)
	stamps := " (timestamp(" + raw + "))"
	return raw + " and on " + scope + " (" +
		"(min by " + scope + stamps + " == max by " + scope + stamps + ")" +
		" and (min by " + scope + stamps + " == on " + scope + " " + scraped + ")" +
		" and on " + scope + " (" + fresh + ")" +
		" and on " + scope + " (" + observed + " <= " + scraped + ")" +
		" and on " + scope + " (" + scraped + " <= time()))"
}

type DiskPair struct {
	Available, Capacity Series
}

// DiskGrid checks both the live result and replayed Evidence. Both byte
// readings must describe one mount, host and exporter on the same grid.
func DiskGrid(series []Series, q datasource.NormalizedQuery, queryType string) (DiskPair, bool) {
	if len(series) != 2 || queryType == datasource.QueryTypeRange && q.Step <= 0 {
		return DiskPair{}, false
	}
	a, c := series[0], series[1]
	if a.Labels["kind"] == "capacity" {
		a, c = c, a
	}
	if a.Labels["kind"] != "available" || c.Labels["kind"] != "capacity" {
		return DiskPair{}, false
	}
	for _, s := range series {
		if _, ok := datasource.DiskLabels(s.Labels, q); !ok || !validRuntimeGrid(s, q, queryType, "project", "host_id", "service", "env", "job", "mount_id", "kind", "instance") {
			return DiskPair{}, false
		}
	}
	for _, k := range []string{"project", "host_id", "instance"} {
		if a.Labels[k] != c.Labels[k] {
			return DiskPair{}, false
		}
	}
	for i, p := range a.Samples {
		total := c.Samples[i].Value
		if total <= 0 || total >= 1<<53 || math.Trunc(total) != total || math.Trunc(p.Value) != p.Value || p.Value > total {
			return DiskPair{}, false
		}
	}
	return DiskPair{a, c}, true
}
