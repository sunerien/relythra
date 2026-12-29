import { describe, expect, it } from "vitest";
import { catalogChange, directoryPage } from "./directoryData";
import { parseSetup, publicMapping, verifySaved } from "./mappingSetup";
import { project, service, setupMapping as mapping, setupOptions as options, setupScope as scope } from "./test/setupFixture";

const page = { configuration: options, items: [mapping], next_cursor: "" };
const form = (fields: Record<string, string>) => {
  const data = new FormData();
  Object.entries(fields).forEach(([key, value]) => data.set(key, value));
  return data;
};

describe("configuration integrity", () => {
  it("keeps exact catalog timestamps and rejects a foreign, unordered or truncated selection", () => {
    const valid = { items: [service], next_after: "" };
    const row = directoryPage(valid, "", project.id).rows[0];
    expect(catalogChange(form({ name: "订单服务" }), row)).toEqual({
      name: "订单服务", expected_updated_at: service.updated_at,
    });
    expect(() => directoryPage(valid, "", service.id)).toThrow();
    expect(() => directoryPage({ ...valid, next_after: "orders" }, "", project.id)).toThrow();
    expect(() => directoryPage(valid, "orders", project.id)).toThrow();
    expect(() => directoryPage({ ...valid, items: [project, project] }, "")).toThrow();
  });

  it("refuses incomplete, mixed, duplicate or unsafe editable mappings", () => {
    for (const change of [
      { next_cursor: "more" }, { configuration: undefined },
      { configuration: { ...options, project_id: service.id }, items: [] },
      { items: [mapping, mapping] }, { items: [{ ...mapping, id: "no" }] },
      { items: [{ ...mapping, project_id: service.id }] },
      { items: [{ ...mapping, secret_ref: "env:PRIVATE" }] },
      { items: [{ ...mapping, templates: [{ source: "PROMETHEUS", id: "unknown" }] }] },
      { items: [{ ...mapping, public_settings: { endpoint: "https://private@metrics.test" } }] },
      { configuration: { ...options, templates: { ...options.templates, LOKI: ["arbitrary query"] } } },
    ]) expect(() => parseSetup({ ...page, ...change }, scope)).toThrow();
  });

  it("derives Compose labels from the authorized selection, ignoring injected form values", () => {
    const fields = { endpoint: "https://metrics.test", host_id: "node-1", container_id: "app-1", project: "wrong", secret_ref: "private" };
    const body = publicMapping(form(fields), "RUNTIME", scope, options);
    expect(body).toEqual({
      ...scope, public_only: true, source_type: "RUNTIME", runtime_type: "docker-compose",
      public_settings: {
        endpoint: fields.endpoint, runtime_labels: {
          project: "shop", service: "orders", env: "dev", host_id: "node-1", container_id: "app-1",
        },
      },
      template_ids: options.templates.RUNTIME,
    });
    for (const invalid of [
      { host_id: " " }, { container_id: "bad value" }, { endpoint: "javascript:alert()" },
      { endpoint: "https://user:password@metrics.test" }, { endpoint: "http://host/path" },
      { endpoint: "http://host?token=key" },
    ]) expect(() => publicMapping(form({ ...fields, ...invalid }), "RUNTIME", scope, options)).toThrow();
  });

  it("rejects a committed result if the scope, version, credential, target or templates changed", () => {
    const row = parseSetup(page, scope).rows[0];
    const body = publicMapping(form({ endpoint: "https://metrics.test", template: mapping.templates[0].id }),
      "PROMETHEUS", scope, options, row);
    const saved = { ...mapping, version: 2 };
    expect(verifySaved(saved, scope, options, body, row).version).toBe(2);
    for (const diff of [
      { version: 1 }, { id: project.id }, { environment: "other" }, { secret_status: "configured" },
      { templates: [] }, { public_settings: { endpoint: "https://other.test" } },
    ]) expect(() => verifySaved({ ...saved, ...diff }, scope, options, body, row)).toThrow();
  });
});
