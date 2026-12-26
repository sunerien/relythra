export const investigationID = "11111111-1111-4111-8111-111111111111";
export const investigationContext = {
  investigation_id: investigationID,
  incident_id: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
  status: "RECEIVED",
  started_at: "2026-11-18T01:01:00Z",
  completed_at: null,
  project: {
    id: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
    slug: "synthetic-shop",
    name: "Synthetic Shop",
  },
  service: {
    id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    slug: "checkout-api",
    name: "Checkout API",
  },
  environment: "prod",
  mapping_status: "MATCHED",
  context_gaps: [],
  alert: {
    id: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
    status: "FIRING",
    severity: "ERROR",
    summary: "Checkout latency rose",
    starts_at: "2026-11-18T01:00:00Z",
    ends_at: null,
    source_reference: "https://grafana.example.test/alert",
  },
};
export const evidence = {
  id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  investigation_id: investigationID,
  source_type: "PROMETHEUS",
  entity_type: "SERVICE",
  entity_id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  observed_start: "2026-11-18T01:00:00Z",
  observed_end: "2026-11-18T01:05:00Z",
  collected_at: null,
  completeness: "PARTIAL",
  query_text: "select duration from queries",
  query_parameters: { template_id: "synthetic-template.v1" },
  value_summary: { gaps: ["synthetic_source_gap"] },
  raw_reference: "https://observability.example.test/explore",
  source_timezone: "UTC",
  source_time_text: "2026-11-18T01:00:00Z",
  independence_group: "synthetic:metrics",
  freshness_seconds: null,
};
export const timeline = {
  investigation_id: investigationID,
  items: [{ ...evidence, relations: [] }],
  total: 1,
  limit: 50,
  offset: 0,
  has_more: false,
};
export const diagnosis = {
  investigation_id: investigationID,
  evidence_total: 2,
  evidence_limit: 100,
  evidence_truncated: false,
  rule_set_version: "v0.6.0",
  status: "CANDIDATES_FOUND",
  missing_requirements: null,
  candidates: [
    {
      entity_type: "SERVICE",
      rule_id: "slow-query-latency-correlation.v1",
      fault_type: "DATABASE_QUERY_LATENCY",
      entity_id: evidence.entity_id,
      confidence: "MEDIUM",
      support_evidence_ids: [evidence.id],
      contradict_evidence_ids: null,
      missing_requirements: ["release_causality_unproven"],
    },
  ],
};

const counterID = "ffffffff-ffff-4fff-8fff-ffffffffffff";
export const report = {
  report_id: "eefd4131-47a7-4443-a301-5372d54b79a8",
  report_version: "v1",
  investigation_id: investigationID,
  rule_set_version: "v0.54.0",
  threshold_version: "v0.54.0",
  proof_policy_version: "v1.16.0",
  evidence_total: 2,
  evidence_limit: 100,
  evidence_truncated: false,
  input_evidence: [
    { evidence_id: evidence.id, source_mapping_type: "PROMETHEUS", source_mapping_version: 3 },
    { evidence_id: counterID, runtime_mapping_version: 9, source_mapping_type: "LOKI", source_mapping_version: 4 },
  ],
  status: "CANDIDATES_FOUND",
  analysis_status: "CANDIDATES_FOUND",
  signal_total: 2,
  eligible_total: 1,
  excluded_reasons: ["no_proof_policy"],
  summary:
    "Review the ranked hypotheses against their supporting evidence, counterevidence and gaps.",
  missing_requirements: ["configuration_error_log"],
  candidates: [
    {
      rule_id: diagnosis.candidates[0].rule_id,
      entity_type: "SERVICE",
      entity_id: evidence.entity_id,
      fault_type: "DATABASE_PERFORMANCE",
      mechanism: "Slow database queries may increase request latency.",
      confidence: "LOW",
      missing_requirements: ["release_causality_unproven"],
      review:
        "Compare query latency and slow logs with request volume and host pressure in the same window.",
      proof: {
        policy_version: "v1.16.0",
        fault_type: "DATABASE_PERFORMANCE",
        confidence: "LOW",
        support_evidence_ids: [evidence.id],
        contradict_evidence_ids: [counterID],
        independent_source_groups: ["prometheus"],
        independent_source_group_count: 1,
        reasons: ["partial_evidence"],
        explanation:
          "A minimum signal is present, but evidence is partial or comes from fewer than two independent source families.",
        assessments: [
          {
            obligation_id: "service_latency_observed",
            status: "satisfied",
            evidence_ids: [evidence.id],
          },
          {
            obligation_id: "resource_and_traffic_alternatives_checked",
            status: "contradicted",
            evidence_ids: [counterID],
          },
          {
            obligation_id: "relevant_deployment_change",
            status: "missing",
            evidence_ids: [],
          },
        ],
      },
    },
  ],
  timeline: [evidence.id, counterID].map((id, index) => ({
    evidence_id: id,
    observed_start: evidence.observed_start,
    observed_end: evidence.observed_end,
    completeness: index ? "COMPLETE" : "PARTIAL",
    source_type: index ? "RUNTIME" : "PROMETHEUS",
  })),
};

export const investigationRow = {
  investigation_id: investigationID,
  project_slug: "synthetic-shop",
  service_slug: "checkout-api",
  environment: "prod",
  status: "RECEIVED",
  severity: "ERROR",
  started_at: "2026-11-18T01:01:00Z",
  duration_ms: 2300,
  deployment_candidate_count: 2,
  report_confidence: null,
};
