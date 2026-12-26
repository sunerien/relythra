import { evidence } from "./investigationFixture.ts";

export const samples = [
  { timestamp: "2026-11-18T01:01:00Z", value: 0 },
  { timestamp: "2026-11-18T01:02:00Z", value: 1.5 },
  { timestamp: "2026-11-18T01:04:00Z", value: 2 },
];

export const host = {
  entity_type: "HOST",
  entity_id: "host-1",
  host_id: "host-1",
  instance: "node:9100",
  measurement: { empty: false, samples },
};

export const hostEvidence = {
  ...evidence,
  source_type: "RUNTIME",
  entity_type: "HOST",
  entity_id: host.host_id,
  query_text: "",
  query_parameters: {
    template_id: "prometheus.runtime.host.cpu.v1",
    template_version: 1,
    underlying_source: "PROMETHEUS",
    host_id: host.host_id,
    time_basis: "query_evaluation_time",
    step: "1m0s",
  },
  value_summary: { measurements: [host] },
};
