package diagnosis

import "time"

// HostDeploymentTiming compares evaluation times with a rollout, not the
// onset of pressure. A release record cannot corroborate resource usage.
type HostDeploymentTiming struct {
	Relation             string    `json:"relation"`
	DeploymentEvidenceID string    `json:"deployment_evidence_id"`
	DeploymentStart      time.Time `json:"deployment_start"`
	DeploymentEnd        time.Time `json:"deployment_end"`
}

func compareHostDeployment(window HostPressureWindow, deployments []Evidence) *HostDeploymentTiming {
	// scopedDeployments already rejected conflicting or incomplete records.
	// Never pick the closest of several plausible releases.
	if len(deployments) != 1 {
		return nil
	}
	event := deployments[0]
	relation := "overlap"
	if window.End.Before(event.ObservedStart) {
		relation = "before"
	} else if window.Start.After(event.ObservedEnd) {
		relation = "after"
	}
	return &HostDeploymentTiming{
		Relation: relation, DeploymentEvidenceID: event.ID,
		DeploymentStart: event.ObservedStart.UTC(), DeploymentEnd: event.ObservedEnd.UTC(),
	}
}

func (timing *HostDeploymentTiming) explain(proof *ProofEvaluation) {
	switch timing.Relation {
	case "before":
		proof.Reasons = append(proof.Reasons, "host_pressure_predates_deployment")
		proof.Explanation += " All three host pressure samples preceded the recorded deployment start. This weighs against the deployment triggering the observed pressure."
	case "after":
		proof.Reasons = append(proof.Reasons, "host_pressure_sampled_after_deployment")
		proof.Explanation += " All three host pressure samples followed the recorded deployment finish. This does not establish when pressure began or what caused it."
	case "overlap":
		proof.Reasons = append(proof.Reasons, "host_pressure_overlaps_deployment")
		proof.Explanation += " The host pressure window touches or overlaps the recorded deployment interval. A strict order cannot be established."
	}
}
