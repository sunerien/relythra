import { object } from "./investigation";
import type { Evidence } from "./investigation";

export type ContainerScope = { host: string; container: string };

const templates = new Map([
  ["prometheus.runtime.container.memory.v1", "容器内存"],
  ["prometheus.runtime.container.cpu.v1", "容器 CPU"],
  ["prometheus.runtime.container.oom_events.v1", "容器 OOM 估算"],
  ["prometheus.runtime.container.start_time.v1", "容器启动时间"],
]);

export function containerMetric(item: Evidence) {
  const query = item.query_parameters;
  if (item.source_type === "RUNTIME" && typeof query.template_id === "string")
    return templates.get(query.template_id);
}

function invalid(): never {
  throw new Error("Invalid container topology");
}

function identity(value: unknown) {
  if (typeof value !== "string" || !/^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value))
    return invalid();
  return value;
}

export function parseRuntimeTopology(item: Evidence) {
  const query = item.query_parameters;
  const host = identity(query.host_id);
  const service = identity(query.service);
  const environment = identity(query.environment);
  const version = query.mapping_version;
  const rows = item.value_summary.measurements;
  if (
    !containerMetric(item) ||
    item.entity_type !== "HOST" ||
    item.entity_id !== host ||
    query.runtime !== "docker-compose" ||
    query.template_version !== 1 ||
    query.underlying_source !== "PROMETHEUS" ||
    query.time_basis !== "query_evaluation_time" ||
    typeof version !== "number" || !Number.isSafeInteger(version) || version < 0 ||
    !Array.isArray(rows) || rows.length > 100
  )
    return invalid();

  const seen = new Set<string>();
  const containers: { id: string; samples: number }[] = [];
  let rawCount = 0;
  for (const value of rows) {
    const row = object(value);
    const id = row.entity_id;
    // Accept only the collector's anonymous identifiers for URL filters.
    if (
      row.entity_type !== "CONTAINER" || row.host_id !== host ||
      typeof id !== "string" || !/^[a-f0-9]{16}$/.test(id) || seen.has(id)
    )
      return invalid();
    seen.add(id);
    if (row.mapping_status === "raw_cgroup_only") {
      if (row.service !== undefined || row.mapping_version !== undefined)
        return invalid();
      rawCount++;
      continue;
    }
    if (
      row.mapping_status !== "explicit_mapping" ||
      row.service !== service || !version || row.mapping_version !== version
    )
      return invalid();
    const measurement = object(row.measurement);
    const samples = measurement.samples;
    if (
      !Array.isArray(samples) || samples.length > 1000 ||
      measurement.empty !== (samples.length === 0)
    )
      return invalid();
    containers.push({ id, samples: samples.length });
  }
  return { host, service, environment, version, containers, rawCount };
}

// The timeline endpoint matches measurement IDs, regardless of mapping version.
export function matchesContainer(item: Evidence, scope: ContainerScope) {
  const rows = item.value_summary.measurements;
  return (
    item.source_type === "RUNTIME" &&
    item.entity_type === "HOST" &&
    item.entity_id === scope.host &&
    item.query_parameters.host_id === scope.host &&
    Array.isArray(rows) &&
    rows.some((value: unknown) => {
      const row = object(value);
      return (
        row.entity_type === "CONTAINER" &&
        row.host_id === scope.host &&
        row.entity_id === scope.container
      );
    })
  );
}
