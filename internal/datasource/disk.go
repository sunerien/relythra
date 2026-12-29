package datasource

import "strings"

// DiskLabels projects only public attribution labels. In particular, device
// names, paths, arbitrary Loki labels and conflicting relabels are not facts.
func DiskLabels(labels map[string]string, q NormalizedQuery) (map[string]string, bool) {
	out := map[string]string{"mount_id": DiskMountID, "env": q.Environment, "service": q.Service}
	if !servicePattern.MatchString(q.Service) || !servicePattern.MatchString(q.Environment) ||
		!servicePattern.MatchString(labels["project"]) || !runtimeIdentityPattern.MatchString(labels["host_id"]) {
		return nil, false
	}
	out["project"], out["host_id"] = labels["project"], labels["host_id"]
	switch q.TemplateID {
	case DiskCapacityTemplate:
		if labels["kind"] != "available" && labels["kind"] != "capacity" || !runtimeIdentityPattern.MatchString(labels["instance"]) {
			return nil, false
		}
		out["job"] = "relythra-disk"
		out["kind"], out["instance"] = labels["kind"], labels["instance"]
	case DiskWritesTemplate:
		if !servicePattern.MatchString(labels["writer_service"]) || !runtimeIdentityPattern.MatchString(labels["writer_instance"]) {
			return nil, false
		}
		out["job"] = "relythra-disk-events"
		out["writer_service"], out["writer_instance"] = labels["writer_service"], labels["writer_instance"]
	default:
		return nil, false
	}
	for k, v := range out {
		if labels[k] != v {
			return nil, false
		}
	}
	for k := range labels {
		if strings.HasPrefix(k, "exported_") {
			return nil, false
		}
	}
	return out, true
}
