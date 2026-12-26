import { expect, it } from "vitest";
import { canInspect, parseMappings } from "./mappingInspection";
import { investigationContext as investigation } from "./test/investigationFixture";

const scope = {
  project_id: investigation.project.id,
  service_id: investigation.service.id,
  environment: "prod",
};
const mapping = {
  ...scope,
  source_type: "LOKI",
  version: 4,
  secret_status: "not_configured",
  templates: [],
  public_settings: { endpoint: "private" },
  secret_ref: "private",
};

it.each([
  ["https://workbench.test", true],
  ["http://workbench.test", false],
  ["http://localhost:5173", true],
  ["http://127.0.0.1:8080", true],
  ["http://[::1]", true],
  ["http://localhost.example.test", false],
])("checks the origin before offering credentials at %s", (url, allowed) => {
  expect(canInspect(scope, new URL(url))).toBe(allowed);
});

it.each(["", "   ", "prod&limit=99", "-prod", "X".repeat(33)])(
  "rejects unsafe scope %j",
  (environment) => {
    expect(canInspect({ ...scope, environment }, new URL("https://workbench.test"))).toBe(
      false,
    );
  },
);

it("retains only status, source, version and template count", () => {
  expect(parseMappings({ items: [mapping], next_cursor: "" }, scope)).toEqual([
    { source: "LOKI", version: 4, configured: false, templates: 0 },
  ]);
});

it.each([
  { project_id: investigation.service.id },
  { service_id: investigation.project.id },
  { environment: "dev" },
  { version: 0 },
  { version: 1.5 },
  { secret_status: "private" },
  { source_type: "unexpected" },
  { templates: null },
  { templates: [{ id: "github.diff.v1", version: 1, source: "GITHUB" }] },
])("rejects invalid metadata %j", (override) => {
  expect(() =>
    parseMappings({ items: [{ ...mapping, ...override }], next_cursor: "" }, scope),
  ).toThrow();
});

it("rejects repeated sources and incomplete pages", () => {
  expect(() => parseMappings({ items: [mapping, mapping], next_cursor: "" }, scope)).toThrow();
  expect(() => parseMappings({ items: [mapping], next_cursor: "more" }, scope)).toThrow();
});

const labels = {
  project: "private",
  service: "private",
  env: "private",
  host_id: "private",
  container_id: "private",
};

function runtime(runtime_type: string, public_settings: unknown) {
  const row = { ...mapping, source_type: "RUNTIME", runtime_type, public_settings };
  const [result] = parseMappings({ items: [row], next_cursor: "" }, scope);
  expect(JSON.stringify(result)).not.toContain("private");
  return result.labelCheck;
}

it("checks the five Compose keys without retaining label values or arbitrary keys", () => {
  expect(runtime("docker-compose", { runtime_labels: labels })).toBe(
    "Compose 必需标签已填齐。",
  );
  expect(runtime("docker-compose", {})).toBe(
    "Compose 缺少标签：project、service、env、host_id、container_id。",
  );
  expect(runtime("docker-compose", {
    runtime_labels: { ...labels, env: " \t", host_id: "\u0085", private: "private" },
  })).toBe("Compose 缺少标签：env、host_id。含不支持的标签。");
  expect(runtime("docker-compose", {
    runtime_labels: { ...labels, private: "private" },
  })).toBe("Compose 含不支持的标签。");
});

it("separates Kubernetes from unknown runtime types", () => {
  expect(runtime("kubernetes", {})).toBe("当前版本不支持 Kubernetes 运行时诊断。");
  expect(runtime("private", {})).toBe("无法核对运行时标签。");
});

it.for([
  null,
  [],
  { runtime_labels: null },
  { runtime_labels: [] },
  { runtime_labels: { ...labels, env: 1 } },
])("limits malformed runtime metadata to an unavailable check for %j", (settings) => {
  expect(runtime("docker-compose", settings)).toBe("无法核对运行时标签。");
});
