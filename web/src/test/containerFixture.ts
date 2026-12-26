import { hostEvidence, samples } from "./hostFixture.ts";

export const mapped = {
  entity_type: "CONTAINER",
  entity_id: "0123456789abcdef",
  host_id: "host-1",
  service: "checkout-api",
  mapping_version: 9,
  mapping_status: "explicit_mapping",
  measurement: { empty: false, samples },
};

export const unmapped = {
  entity_type: "CONTAINER",
  entity_id: "999999999999aaaa",
  host_id: "host-1",
  mapping_status: "raw_cgroup_only",
  measurement: { empty: false, samples },
};

export const containerEvidence = {
  ...hostEvidence,
  query_parameters: {
    ...hostEvidence.query_parameters,
    runtime: "docker-compose",
    template_id: "prometheus.runtime.container.memory.v1",
    service: mapped.service,
    environment: "prod",
    mapping_version: mapped.mapping_version,
  },
  value_summary: { measurements: [mapped, unmapped] },
};
