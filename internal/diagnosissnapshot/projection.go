package diagnosissnapshot

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/Weiki886/relythra/internal/diagnosis"
	"github.com/Weiki886/relythra/internal/domain"
	"github.com/Weiki886/relythra/internal/model"
	"github.com/Weiki886/relythra/internal/store"
)

// No open maps or free text from evidence, registrations or rules cross
// this boundary. Aliases are local to this one projection.
type projection struct {
	Version         string        `json:"version"`
	Task            string        `json:"task"`
	InvestigationID string        `json:"investigation_id"`
	Observations    []observation `json:"trusted_evidence"`
	Excerpts        []excerpt     `json:"untrusted_excerpts"`
	Options         []option      `json:"options"`
}
type observation struct {
	ReportObservation
	Deployment string `json:"deployment_event_id,omitempty"`
	Release    string `json:"release_id,omitempty"`
}
type excerpt struct {
	ID      string   `json:"evidence_id"`
	Trust   string   `json:"trust"`
	Signals []string `json:"signals"`
}
type option struct {
	Hypothesis *diagnosis.Hypothesis `json:"hypothesis,omitempty"`
	Option     int                   `json:"option"`
	Entity     string                `json:"entity"`
	FaultType  string                `json:"fault_type"`
	Mechanism  string                `json:"mechanism"`
	Trigger    string                `json:"trigger_change"`
	Impact     string                `json:"impact"`
	Support    []string              `json:"support"`
	Counter    []string              `json:"counter"`
}

func promptVersion(report Report) string {
	if report.HypothesisVersion == "" {
		return model.LegacyVersion
	}
	if report.ProofPolicyVersion == "v1.16.0" {
		return model.PreviousVersion
	}
	return model.Version
}

func project(report Report, items []store.InvestigationTimelineItem) (projection, string) {
	p := projection{Version: promptVersion(report), Task: model.Task, InvestigationID: report.InvestigationID, Excerpts: []excerpt{}}
	if p.Version == model.LegacyVersion {
		p.Task = model.LegacyTask
	}
	if !domain.IsID(report.InvestigationID) || len(items) != report.EvidenceTotal || report.EvidenceTruncated {
		return projection{}, "invalid_context"
	}
	if len(report.Candidates) > 32 {
		return projection{}, "input_budget"
	}
	sources := map[string]string{}
	for i, item := range items {
		if item.InvestigationID != p.InvestigationID || !domain.IsID(item.ID) || sources[item.ID] != "" {
			return projection{}, "invalid_context"
		}
		sources[item.ID] = item.SourceType
		switch item.Completeness {
		case "COMPLETE", "MISSING", "PARTIAL", "EXPIRED":
		default:
			return projection{}, "invalid_context"
		}
		obs := observation{ReportObservation: report.Timeline[i]}
		switch item.SourceType {
		case "DEPLOYMENT", "GITHUB":
			var params struct {
				Event string `json:"deployment_event_id"`
			}
			if json.Unmarshal(item.QueryParameters, &params) == nil && domain.IsID(params.Event) {
				obs.Deployment = params.Event
			}
			if item.SourceType == "DEPLOYMENT" && obs.Deployment != "" {
				var value struct {
					Release string `json:"release_id"`
				}
				if json.Unmarshal(item.ValueSummary, &value) == nil && domain.IsID(value.Release) {
					obs.Release = value.Release
				}
			}
		case "PROMETHEUS", "LOKI", "GRAFANA", "RUNTIME":
		default:
			return projection{}, "invalid_context"
		}
		if item.SourceType == "LOKI" || item.SourceType == "GITHUB" {
			p.Excerpts = append(p.Excerpts, excerpt{item.ID, "untrusted_data", signals(item)})
		}
		p.Observations = append(p.Observations, obs)
	}
	for i, c := range report.Candidates {
		entity := strings.ToLower(c.EntityType)
		switch entity {
		case "service", "container", "host":
		default:
			return projection{}, "invalid_context"
		}
		mechanism := map[string]string{
			diagnosis.ProofFaultSlowSQL: "slow_query", diagnosis.ProofFaultConfiguration: "configuration",
			diagnosis.ProofFaultMemoryLeak: "memory_growth", diagnosis.ProofFaultRuntimeResource: "resource_pressure",
			diagnosis.ProofFaultDiskCapacity: "disk_capacity",
		}[c.FaultType]
		support, counter := c.Proof.SupportEvidenceIDs, c.Proof.ContradictEvidenceIDs
		if mechanism == "" || len(support) == 0 || c.Proof.FaultType != c.FaultType {
			return projection{}, "invalid_context"
		}
		if len(support) > 32 || len(counter) > 32 {
			return projection{}, "input_budget"
		}
		impact, trigger := entity, "unconfirmed"
		if h := c.Hypothesis; h != nil {
			impact, trigger = h.AffectedScope, h.TriggerChange
			for _, refs := range [][]string{h.EntityEvidenceIDs, h.MechanismEvidenceIDs, h.ScopeEvidenceIDs, h.ChangeEvidenceIDs} {
				for _, id := range refs {
					if sources[id] == "" {
						return projection{}, "invalid_context"
					}
				}
			}
		}
		for _, id := range support {
			if sources[id] == "" {
				return projection{}, "invalid_context"
			}
			if report.HypothesisVersion == "" && sources[id] == "GITHUB" && !report.DeploymentCoverage.Incomplete() {
				trigger = "linked_diff"
			}
		}
		for _, id := range counter {
			if sources[id] == "" {
				return projection{}, "invalid_context"
			}
		}
		p.Options = append(p.Options, option{
			Option: i + 1, Entity: fmt.Sprintf("%s-%d", entity, i+1), FaultType: c.FaultType,
			Mechanism: mechanism, Trigger: trigger, Impact: impact, Hypothesis: c.Hypothesis,
			Support: sortedIDs(support), Counter: sortedIDs(counter),
		})
	}
	return p, ""
}

func sortedIDs(ids []string) []string {
	copyIDs := append([]string{}, ids...)
	slices.Sort(copyIDs)
	return copyIDs
}

// Only emit fixed vocabulary, even after the connector has redacted text.
// The model cannot treat these hints as independently verified facts.
func signals(item store.InvestigationTimelineItem) []string {
	result := []string{}
	var value struct {
		Entries []struct {
			Line struct {
				Content string `json:"content"`
			} `json:"line"`
		} `json:"entries"`
		Diff struct {
			Content string `json:"content"`
		} `json:"diff"`
	}
	if len(item.ValueSummary) > 256<<10 || json.Unmarshal(item.ValueSummary, &value) != nil {
		return result
	}
	scan := func(text string) {
		text = strings.ToLower(text)
		for _, word := range []string{"slow query", "timeout", "oom", "select", "index", "config", "memory", "cpu", "error"} {
			if strings.Contains(text, word) && !slices.Contains(result, word) {
				result = append(result, word)
			}
		}
	}
	if item.SourceType == "GITHUB" {
		scan(value.Diff.Content)
	} else {
		for _, entry := range value.Entries {
			scan(entry.Line.Content)
		}
	}
	slices.Sort(result)
	return result
}
