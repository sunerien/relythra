import { describe, expect, it } from "vitest";
import {
  parseDiagnosis,
  parseDiagnosisReport,
  parseEvidence,
  parseTimeline,
  parseInvestigationContext,
  parseInvestigationPage,
  parseMetricTrend,
  safeSourceURL,
} from "./investigation";
import {
  diagnosis,
  report,
  evidence,
  investigationContext,
  investigationRow,
  timeline,
} from "./test/investigationFixture";

describe("latest confirmed deployment", () => {
  const at = "2026-11-18T01:00:04Z";
  function parse(latest: unknown, count = 2) {
    return parseInvestigationPage({
      items: [{ ...investigationRow, deployment_candidate_count: count, latest_deployment: latest }],
      limit: 20,
    }).items[0];
  }

  it("preserves legacy counts and suppresses absent or redacted versions", () => {
    expect(parse(undefined).latest_deployment).toBeUndefined();
    expect(parse({ state: "missing" }, 0).latest_deployment?.state).toBe("missing");
    for (const version of [
      undefined,
      "[REDACTED]",
      "[REDACTED JWT]",
      "[REDACTED GITHUB TOKEN]",
      "[REDACTED SLACK TOKEN]",
      "[REDACTED AWS KEY]",
      "[REDACTED API KEY]",
      "v1-[REDACTED GITHUB TOKEN]-beta",
    ]) {
      const row = parse({ state: "confirmed", version, finished_at: at });
      expect(row.latest_deployment?.version).toBeUndefined();
      expect(row.latest_deployment?.finished_at).toBe(at);
    }
  });

  it("rejects contradictory states instead of guessing a version", () => {
    for (const latest of [
      {}, null, { state: "unknown" }, { state: "missing" },
      { state: "confirmed" }, { state: "confirmed", finished_at: "yesterday" },
      { state: "confirmed", finished_at: at, version: "v1 token=unsafe" },
      { state: "tied", finished_at: at, version: "v1" },
      { state: "unconfirmed", finished_at: at }, { state: "incomplete", version: "v1" },
    ]) {
      expect(() => parse(latest)).toThrow("Invalid API response");
    }
    expect(() => parse({ state: "confirmed", finished_at: at }, 0)).toThrow();
    expect(() => parse({ state: "tied", finished_at: at }, 1)).toThrow();
  });
});

describe("read-only API contracts", () => {
  it("decodes current investigation context and explicit absent alert/mapping", () => {
    expect(parseInvestigationContext(investigationContext)).toEqual(
      investigationContext,
    );
    expect(
      parseInvestigationContext({
        ...investigationContext,
        alert: null,
        service: null,
        environment: null,
        mapping_status: "NEEDS_MAPPING",
        context_gaps: ["alert_not_linked", "service_mapping_missing"],
      }).alert,
    ).toBeNull();
    expect(
      parseInvestigationContext({
        ...investigationContext,
        service: null,
        environment: null,
        mapping_status: "CONFLICT",
        context_gaps: ["mapping_conflict"],
      }).mapping_status,
    ).toBe("CONFLICT");
  });
  it.each([
    { ...investigationContext, investigation_id: "other" },
    { ...investigationContext, status: "HEALTHY" },
    { ...investigationContext, mapping_status: "GUESS" },
    { ...investigationContext, service: null },
    { ...investigationContext, mapping_status: "CONFLICT" },
    { ...investigationContext, environment: 42 },
    { ...investigationContext, started_at: "yesterday" },
    { ...investigationContext, alert: {} },
    {
      ...investigationContext,
      alert: { ...investigationContext.alert, severity: "HIGH" },
    },
    {
      ...investigationContext,
      alert: { ...investigationContext.alert, ends_at: "2026-01-01T00:00:00Z" },
    },
  ])("rejects malformed investigation context", (input) => {
    expect(() => parseInvestigationContext(input)).toThrow();
  });
  it("normalizes nullable Go slices", () => {
    expect(parseDiagnosis(diagnosis).missing_requirements).toEqual([]);
    expect(
      parseDiagnosis(diagnosis).candidates[0].contradict_evidence_ids,
    ).toEqual([]);
    expect(parseTimeline({ ...timeline, items: null }).items).toEqual([]);
    expect(parseEvidence(evidence).collected_at).toBeNull();
  });
  it.each([
    { ...diagnosis, status: "HEALTHY" },
    { ...diagnosis, evidence_truncated: "false" },
    {
      ...diagnosis,
      candidates: [{ ...diagnosis.candidates[0], confidence: "99%" }],
    },
  ])("rejects malformed diagnosis instead of inferring success", (input) => {
    expect(() => parseDiagnosis(input)).toThrow();
  });
  it("decodes known legacy candidates without entity_type and rejects unknown entities", () => {
    const legacy = { ...diagnosis.candidates[0] };
    delete (legacy as Partial<typeof legacy> & { entity_type?: string }).entity_type;
    expect(parseDiagnosis({ ...diagnosis, candidates: [legacy] }).candidates[0].entity_type).toBe("SERVICE");
    const hostCandidate = { ...legacy, rule_id: "host-resource-pressure-signal.v1" };
    expect(parseDiagnosis({ ...diagnosis, candidates: [hostCandidate] }).candidates[0].entity_type).toBe("HOST");
    expect(() => parseDiagnosis({ ...diagnosis, candidates: [{ ...legacy, rule_id: "unknown.v1" }] })).toThrow("Invalid API response");
    expect(() => parseDiagnosis({ ...diagnosis, candidates: [{ ...legacy, entity_type: "INVALID" }] })).toThrow("Invalid API response");
  });
  it("accepts bounded container restart candidate identities and rejects invalid entities", () => {
    const candidate = diagnosis.candidates[0];
    expect(parseDiagnosis({
      ...diagnosis,
      candidates: [{
        ...candidate,
        entity_type: "CONTAINER",
        entity_id: "system.slice/docker-abc.scope",
      }],
    }).candidates[0].entity_id).toBe("system.slice/docker-abc.scope");
    expect(() => parseDiagnosis({
      ...diagnosis,
      candidates: [{ ...candidate, entity_type: "CONTAINER", entity_id: "bad\nidentity" }],
    })).toThrow("Invalid API response");
    expect(() => parseDiagnosis({
      ...diagnosis,
      candidates: [{ ...candidate, entity_type: "SERVICE", entity_id: "container-id" }],
    })).toThrow("Invalid API response");
  });
  it("rejects malformed timeline and Evidence", () => {
    expect(() => parseTimeline({ ...timeline, has_more: "false" })).toThrow();
    expect(() => parseTimeline({ ...timeline, offset: -1 })).toThrow();
    expect(() =>
      parseEvidence({ ...evidence, completeness: "HEALTHY" }),
    ).toThrow("Invalid API response");
    expect(() =>
      parseEvidence({ ...evidence, observed_start: "invalid" }),
    ).toThrow("Invalid API response");
  });
  it.each([
    "javascript:alert(1)",
    "data:text/html,hi",
    "//example.test",
    "https://user:pass@example.test",
    "not-a-url",
  ])("does not make %s clickable", (url) => {
    expect(safeSourceURL(url)).toBeNull();
  });
  it("permits absolute HTTP(S) source links", () => {
    expect(safeSourceURL("https://example.test/explore?q=1")).toBe(
      "https://example.test/explore?q=1",
    );
  });
});

describe("Prometheus Evidence metric trends", () => {
  const summary = {
    series: [
      {
        labels: { service: "checkout-api", instance: "app-1" },
        samples: [
          { timestamp: "2026-11-18T01:00:00Z", value: 12.5 },
          { timestamp: "2026-11-18T01:01:00Z", value: 14 },
        ],
      },
      {
        labels: { instance: "app-2", service: "checkout-api" },
        samples: [{ timestamp: "2026-11-18T01:00:00Z", value: 9 }],
      },
    ],
  };

  it("preserves independent series, stable label names, UTC times and units", () => {
    expect(
      parseMetricTrend(
        summary,
        "milliseconds",
        "2026-11-18T01:00:00Z",
        "2026-11-18T01:05:00Z",
      ),
    ).toEqual({
      unit: "milliseconds",
      series: [
        {
          name: "instance=app-1, service=checkout-api",
          samples: [
            { timestamp: Date.parse("2026-11-18T01:00:00Z"), value: 12.5 },
            { timestamp: Date.parse("2026-11-18T01:01:00Z"), value: 14 },
          ],
        },
        {
          name: "instance=app-2, service=checkout-api",
          samples: [
            { timestamp: Date.parse("2026-11-18T01:00:00Z"), value: 9 },
          ],
        },
      ],
    });
  });

  it("sorts samples by time without combining or changing their values", () => {
    const trend = parseMetricTrend(
      {
        series: [
          {
            labels: {},
            samples: [
              { timestamp: "2026-11-18T01:02:00Z", value: 2 },
              { timestamp: "2026-11-18T01:01:00Z", value: 1 },
            ],
          },
        ],
      },
      "bytes",
      "2026-11-18T01:00:00Z",
      "2026-11-18T01:05:00Z",
    );
    expect(trend.series[0].samples.map((sample) => sample.value)).toEqual([
      1, 2,
    ]);
  });

  it("returns an empty trend for an empty series list", () => {
    expect(
      parseMetricTrend(
        { series: [] },
        "bytes",
        "2026-11-18T01:00:00Z",
        "2026-11-18T01:05:00Z",
      ),
    ).toEqual({
      unit: "bytes",
      series: [],
    });
  });

  it.each([
    { series: "not-an-array" },
    { series: [{ labels: {}, samples: [{ timestamp: "invalid", value: 1 }] }] },
    { series: [{ labels: {}, samples: [{ timestamp: "2026-11-18T01:00:00Z", value: Number.NaN }] }] },
    { series: [{ labels: {}, samples: [{ timestamp: "2026-11-18T01:00:00Z", value: Number.POSITIVE_INFINITY }] }] },
    { series: [{ labels: { service: 1 }, samples: [] }] },
    { series: [{ labels: {}, samples: "not-an-array" }] },
  ])("rejects malformed metric series", (value) => {
    expect(() =>
      parseMetricTrend(
        value,
        "bytes",
        "2026-11-18T01:00:00Z",
        "2026-11-18T01:05:00Z",
      ),
    ).toThrow("Invalid API response");
  });

  it("rejects data that exceeds the bounded chart size", () => {
    expect(() =>
      parseMetricTrend(
        {
          series: Array.from({ length: 11 }, () => ({ labels: {}, samples: [] })),
        },
        "bytes",
        "2026-11-18T01:00:00Z",
        "2026-11-18T01:05:00Z",
      ),
    ).toThrow("Invalid API response");
    expect(() =>
      parseMetricTrend(
        {
          series: [
            {
              labels: {},
              samples: Array.from({ length: 241 }, (_, index) => ({
                timestamp: new Date(Date.UTC(2026, 10, 18, 1, index)).toISOString(),
                value: index,
              })),
            },
          ],
        },
        "bytes",
        "2026-11-18T01:00:00Z",
        "2026-11-18T01:05:00Z",
      ),
    ).toThrow("Invalid API response");
  });

  it("rejects samples outside the Evidence observation interval", () => {
    expect(() =>
      parseMetricTrend(
        {
          series: [
            {
              labels: {},
              samples: [{ timestamp: "2026-11-18T00:59:59Z", value: 1 }],
            },
          ],
        },
        "bytes",
        "2026-11-18T01:00:00Z",
        "2026-11-18T01:05:00Z",
      ),
    ).toThrow("Invalid API response");
  });
});

describe("rule report contract", () => {
  it("exports selected fields only, including mapping versions", () => {
    const parsed = parseDiagnosisReport({
      ...report,
      secret: "ignored",
      timeline: report.timeline.map((row) => ({
        ...row,
        query_text: "ignored",
      })),
      candidates: report.candidates.map((item) => ({
        ...item,
        proof: { ...item.proof, raw: "ignored" },
      })),
    });
    expect(JSON.parse(JSON.stringify(parsed))).toEqual(report);
  });
  it("accepts legacy reports and checks versions against the referenced source", () => {
    const [metrics, runtime] = report.input_evidence;
    const legacy = {
      ...report, report_id: undefined,
      candidates: report.candidates.map((candidate) => ({ ...candidate, mechanism: undefined })),
      input_evidence: [{ evidence_id: metrics.evidence_id }, { evidence_id: runtime.evidence_id, runtime_mapping_version: 9 }],
    };
    expect(parseDiagnosisReport(legacy)).toEqual(legacy);
    expect(parseDiagnosisReport({ ...report, timeline: [...report.timeline].reverse() }).input_evidence)
      .toEqual(report.input_evidence);
    for (const patch of [
      { report_id: "invalid" },
      { input_evidence: [metrics, { ...runtime, source_mapping_type: "GITHUB" }] },
      ...[
        { source_mapping_type: undefined }, { source_mapping_version: undefined },
        { source_mapping_version: 0 }, { source_mapping_version: true },
        { source_mapping_type: "LOKI" }, { runtime_mapping_version: 1 },
      ].map((change) => ({ input_evidence: [{ ...metrics, ...change }, runtime] })),
    ]) {
      expect(() => parseDiagnosisReport({ ...report, ...patch })).toThrow();
    }
  });
  it("rejects inconsistent counts, ownership, proof and timeline references", () => {
    const candidate = report.candidates[0];
    for (const patch of [
      { report_version: "v2" },
      { eligible_total: 2 },
      { evidence_total: 3 },
      { evidence_truncated: true },
      { input_evidence: null },
      { timeline: [report.timeline[1], report.timeline[1]] },
      { candidates: [{ ...candidate, confidence: "HIGH" }] },
      {
        candidates: [
          {
            ...candidate,
            proof: { ...candidate.proof, policy_version: "old" },
          },
        ],
      },
      {
        candidates: [
          {
            ...candidate,
            proof: {
              ...candidate.proof,
              support_evidence_ids: [evidence.entity_id],
            },
          },
        ],
      },
      {
        candidates: [
          {
            ...candidate,
            proof: {
              ...candidate.proof,
              assessments: [
                {
                  obligation_id: "unknown",
                  status: "satisfied",
                  evidence_ids: [evidence.entity_id],
                },
              ],
            },
          },
        ],
      },
    ])
      expect(() => parseDiagnosisReport({ ...report, ...patch })).toThrow();
  });
});
