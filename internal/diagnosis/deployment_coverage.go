package diagnosis

import "time"

// ObservationPlan describes the shared worker window. Individual tools can
// narrow it further. A firing alert has an open requested end.
type ObservationPlan struct {
	RequestedStart time.Time  `json:"requested_start"`
	RequestedEnd   *time.Time `json:"requested_end,omitempty"`
	Start          time.Time  `json:"start"`
	End            time.Time  `json:"end"`
	EndBound       string     `json:"end_bound"`
	GitHubSkip     string     `json:"github_skip,omitempty"`
}

type DeploymentCheck struct {
	DeploymentID string `json:"deployment_id"`
	Status       string `json:"status"`
	Reason       string `json:"reason"`
	EvidenceID   string `json:"evidence_id,omitempty"`
}

// Omitted counts overlaps outside the persisted selection. They have no
// candidate IDs and must never count as checked.
type DeploymentCoverage struct {
	Observation *ObservationPlan  `json:"observation,omitempty"`
	Candidates  []DeploymentCheck `json:"candidates"`
	Omitted     int               `json:"omitted"`
}

func (c *DeploymentCoverage) Incomplete() bool {
	if c == nil {
		return false
	}
	if c.Omitted > 0 {
		return true
	}
	for _, check := range c.Candidates {
		if check.Status != "verified" {
			return true
		}
	}
	return false
}
