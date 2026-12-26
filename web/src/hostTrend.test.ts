import { describe, expect, it } from "vitest";
import { hostLineData, parseHostTrend } from "./hostTrend";
import { parseEvidence } from "./investigation";
import { host, hostEvidence, samples } from "./test/hostFixture";

function decode(query = {}, measurements: unknown = [host]) {
  return parseHostTrend(parseEvidence({
    ...hostEvidence,
    query_parameters: { ...hostEvidence.query_parameters, ...query },
    value_summary: { measurements },
  }));
}

describe("Runtime host evidence", () => {
  it.each([
    ["cpu", "cores"],
    ["memory_available", "bytes"],
    ["load", "load_average"],
  ])("uses the registered %s unit and keeps observations separate", (name, unit) => {
    const trend = decode(
      { template_id: "prometheus.runtime.host." + name + ".v1", unit: "%" },
      [host, { ...host, instance: "node2:9100" }],
    );
    expect(trend.unit).toBe(unit);
    expect(trend.series.map((s) => s.name)).toEqual(["观测 1", "观测 2"]);
    expect(JSON.stringify(trend)).not.toContain("9100");
  });

  it("sorts samples without filling missing points or losing zeros", () => {
    const trend = decode({}, [
      { ...host, measurement: { empty: false, samples: [...samples].reverse() } },
    ]);
    expect(trend.series[0].samples).toHaveLength(3);
    expect(hostLineData(trend.series[0].samples, trend.stepMs)).toEqual([
      [Date.parse(samples[0].timestamp), 0],
      [Date.parse(samples[1].timestamp), 1.5],
      "-",
      [Date.parse(samples[2].timestamp), 2],
    ]);
  });

  it("keeps legacy points disconnected without an explicit step", () => {
    const trend = decode({ step: undefined });
    expect(hostLineData(trend.series[0].samples, trend.stepMs)).toHaveLength(5);
    expect(decode({ step: "1m30s" }).stepMs).toBe(90000);
    expect(decode({ step: "5s" }).stepMs).toBe(5000);
  });

  it("bounds a dense runtime series independently of the service chart limit", () => {
    const dense = Array.from({ length: 1001 }, (_, index) => ({
      timestamp: new Date(Date.parse(samples[0].timestamp) + index * 5000).toISOString(),
      value: index,
    }));
    const snapshot = (count: number) => parseEvidence({
      ...hostEvidence,
      observed_end: dense[1000].timestamp,
      query_parameters: { ...hostEvidence.query_parameters, step: "5s" },
      value_summary: {
        measurements: [
          { ...host, measurement: { empty: false, samples: dense.slice(0, count) } },
        ],
      },
    });
    expect(parseHostTrend(snapshot(1000)).series[0].samples).toHaveLength(1000);
    expect(() => parseHostTrend(snapshot(1001))).toThrow();
  });

  it("keeps empty measurements distinct from zero-valued samples", () => {
    const empty = { ...host, measurement: { empty: true, samples: [] } };
    expect(decode({}, [empty]).series[0].samples).toEqual([]);
  });

  it.each([
    { template_id: "prometheus.runtime.container.cpu.v1" },
    { underlying_source: "LOKI" },
    { template_version: 2 },
    { host_id: "other" },
    { time_basis: "unverified_log_time" },
    { step: "5m1s" },
    { step: "0s" },
  ])("rejects unsupported query metadata %#", (query) => {
    expect(() => decode(query)).toThrow();
  });

  it.each([
    null,
    [null],
    [{ ...host, entity_type: "CONTAINER" }],
    [{ ...host, entity_id: "other" }],
    [{ ...host, host_id: "other" }],
    [{ ...host, measurement: { empty: true, samples } }],
    Array(11).fill(host),
  ].map((rows) => ({ rows })))("rejects inconsistent or excessive observations %#", ({ rows }) => {
    expect(() => decode({}, rows)).toThrow();
  });

  it.each([
    [samples[0], samples[0]],
    [{ ...samples[0], value: null }],
    [{ ...samples[0], value: Infinity }],
    [{ ...samples[0], timestamp: "2026-11-18T01:06:00Z" }],
  ])("rejects ambiguous or invalid samples %#", (...points) => {
    expect(() => decode({}, [
      { ...host, measurement: { empty: false, samples: points } },
    ])).toThrow();
  });
});
