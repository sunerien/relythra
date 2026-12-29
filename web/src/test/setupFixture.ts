export const project = {
  id: "aaaaaaaa-1111-4111-8111-111111111111", name: "商店", slug: "shop",
  updated_at: "2026-12-27T06:53:01.123456Z",
};
export const service = {
  id: "aaaaaaaa-2222-4222-8222-222222222222", name: "订单", slug: "orders",
  project_id: project.id, updated_at: "2026-12-27T06:53:02.654321Z",
};
export const setupScope = { project_id: project.id, service_id: service.id, environment: "dev" };
export const setupOptions = {
  ...setupScope,
  project: project.slug,
  service: service.slug,
  templates: {
    PROMETHEUS: ["prometheus.service.latency.v1", "prometheus.service.request_rate.v1"],
    LOKI: ["loki.service.errors.v1"],
    GITHUB: ["github.commits.v1"],
    GRAFANA: ["grafana.health.v1"],
    RUNTIME: ["runtime.containers.v1", "runtime.events.v1", "runtime.host.v1"],
  },
};
export const setupMapping = {
  ...setupScope,
  id: "aaaaaaaa-3333-4333-8333-333333333333",
  version: 1, source_type: "PROMETHEUS", secret_status: "not_configured",
  templates: [{ id: "prometheus.service.latency.v1", source: "PROMETHEUS", version: 1 }],
  public_settings: { endpoint: "https://metrics.test" },
};
export const pendingAlert = {
  alert_id: "22222222-2222-4222-8222-222222222222",
  incident_id: "33333333-3333-4333-8333-333333333333",
  project_id: project.id, project: project.slug, version: 3, severity: "WARNING",
  starts_at: "2026-11-22T12:00:00Z", alert_name: "HighLatency",
  service_hint: "unknown", environment_hint: "dev",
};
