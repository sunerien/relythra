import { expect, it } from "vitest";
import { collectionGap } from "./collectionGap";
import { parseEvidence } from "./investigation";
import { evidence } from "./test/investigationFixture";

const template = { template_id: "loki.service.errors.v1", template_version: 1 };
const summary = { kind: "collection_gap", reason_code: "timeout", ...template };

function read(value_summary: unknown, overrides = {}) {
  return collectionGap(
    parseEvidence({
      ...evidence,
      source_type: "LOKI",
      completeness: "MISSING",
      query_parameters: template,
      value_summary,
      ...overrides,
    }),
  );
}

it.each([
  ["timeout", "查询超时"],
  ["rate_limited", "请求被限流"],
  ["permission_denied", "权限不足"],
  ["unavailable", "数据源不可用"],
  ["invalid_response", "响应异常"],
  ["request_rejected", "请求被拒绝"],
  ["unknown", "原因未知"],
  ["missing_mapping", "缺少映射"],
  ["collector_not_implemented", "采集器未实现"],
  ["missing_revision", "缺少提交版本"],
  ["result_limit", "结果超限"],
])("explains the stored %s code", (reason_code, reason) => {
  const gap = read({ ...summary, reason_code });
  expect(gap?.title).toBe("采集缺口 · " + reason);
  expect(gap?.code).toBe(reason_code);
  expect(gap?.advice).toBeTruthy();
});

it("does not infer a collection failure from an empty result or unrelated source", () => {
  expect(read({ empty: true, entries: [] })).toBeNull();
  expect(read(summary, { source_type: "GRAFANA" })).toBeNull();
  expect(read(summary, { completeness: "COMPLETE" })).toBeNull();
});

it("accepts a legacy reason without duplicated template metadata", () => {
  expect(read({ kind: "collection_gap", reason_code: "timeout" })?.code).toBe(
    "timeout",
  );
});

it.each([
  { reason_code: "constructor" },
  { reason_code: "<img src=x>" },
  { reason_code: ["timeout"] },
  { template_id: "loki.container.restarts.v1" },
  { template_version: 2 },
  { template_version: undefined },
])("withholds specific advice for inconsistent metadata %j", (fields) => {
  const gap = read({ ...summary, ...fields });
  expect(gap?.title).toBe("采集缺口 · 原因待核对");
  expect(gap?.code).toBeUndefined();
});

it("checks the template source even if both copies agree", () => {
  const wrong = { ...template, template_id: "github.diff.v1" };
  expect(
    read({ ...summary, ...wrong }, { query_parameters: wrong })?.code,
  ).toBeUndefined();
});
