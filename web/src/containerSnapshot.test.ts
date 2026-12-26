import { describe, expect, it } from "vitest";
import { parseEvidence } from "./investigation";
import { containerMetric, parseRuntimeTopology } from "./containerSnapshot";
import { containerEvidence, mapped, unmapped } from "./test/containerFixture";

function snapshot(measurements: unknown, query = {}) {
  return parseEvidence({
    ...containerEvidence,
    query_parameters: { ...containerEvidence.query_parameters, ...query },
    value_summary: { measurements },
  });
}

describe("runtime topology", () => {
  it.each(["memory", "cpu", "oom_events", "start_time"])(
    "separates mapped and raw identities for %s",
    (metric) => {
      const item = snapshot([unmapped, mapped], {
        template_id: "prometheus.runtime.container." + metric + ".v1",
      });
      expect(containerMetric(item)).toBeTruthy();
      const result = parseRuntimeTopology(item);
      expect(result.containers).toEqual([{ id: mapped.entity_id, samples: 3 }]);
      expect(result.rawCount).toBe(1);
      expect(JSON.stringify(result)).not.toContain(unmapped.entity_id);
    },
  );

  it("keeps mapped containers with no samples and reports raw-only snapshots", () => {
    const empty = { ...mapped, measurement: { empty: true, samples: [] } };
    expect(parseRuntimeTopology(snapshot([empty])).containers[0].samples).toBe(0);
    expect(parseRuntimeTopology(snapshot([unmapped])).containers).toEqual([]);
  });

  it.each([
    { host_id: "another-host" },
    { mapping_version: 0 },
    { service: "another-service" },
    { environment: "" },
    { runtime: "other" },
    { underlying_source: "LOKI" },
    { template_version: 2 },
    { template_id: "prometheus.runtime.host.cpu.v1" },
  ])("rejects inconsistent snapshot scope %#", (query) => {
    expect(() => parseRuntimeTopology(snapshot([mapped], query))).toThrow();
  });

  it.each([
    { entity_id: "/system.slice/raw.scope" },
    { host_id: "another-host" },
    { entity_type: "HOST" },
    { service: "inventory" },
    { mapping_version: 8 },
    { mapping_status: "unknown" },
    { mapping_status: "raw_cgroup_only" },
    { measurement: { empty: true, samples: [{}] } },
  ])("rejects invalid observations %#", (change) => {
    expect(() => parseRuntimeTopology(snapshot([{ ...mapped, ...change }]))).toThrow();
  });

  it("refuses ambiguous identities, malformed and oversized snapshots", () => {
    for (const rows of [null, [mapped, mapped], Array(101).fill(unmapped)]) {
      expect(() => parseRuntimeTopology(snapshot(rows))).toThrow();
    }
  });
});
