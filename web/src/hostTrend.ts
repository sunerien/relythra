import { maxMetricSeries, object, parseMetricSamples } from "./investigation";
import type { Evidence, MetricTrend } from "./investigation";

// Units come from the registered Prometheus expressions, not arbitrary labels.
const templates = new Map([
  ["prometheus.runtime.host.cpu.v1", { title: "宿主机 CPU 使用量", unit: "cores" }],
  ["prometheus.runtime.host.memory_available.v1", { title: "宿主机可用内存", unit: "bytes" }],
  ["prometheus.runtime.host.load.v1", { title: "宿主机一分钟负载", unit: "load_average" }],
]);

export function hostMetric(item: Evidence) {
  const query = item.query_parameters;
  if (
    item.source_type === "RUNTIME" &&
    item.entity_type === "HOST" &&
    item.entity_id?.trim() &&
    item.entity_id === query.host_id &&
    query.underlying_source === "PROMETHEUS" &&
    query.time_basis === "query_evaluation_time" &&
    query.template_version === 1 &&
    typeof query.template_id === "string"
  )
    return templates.get(query.template_id);
}

function invalid(): never {
  throw new Error("Invalid host metric snapshot");
}

// Runtime serializes whole-second Go durations, for example 15s or 1m30s.
function stepMilliseconds(value: unknown) {
  if (value === undefined) return null;
  if (typeof value !== "string") return invalid();
  const match = /^(?:([1-5])m)?([0-9]|[1-5][0-9])s$/.exec(value);
  if (!match) return invalid();
  const seconds = Number(match[1] ?? 0) * 60 + Number(match[2]);
  if (seconds < 5 || seconds > 300) return invalid();
  return seconds * 1000;
}

export type HostTrend = MetricTrend & { title: string; stepMs: number | null };

export function parseHostTrend(item: Evidence): HostTrend {
  const metric = hostMetric(item);
  const rows = item.value_summary.measurements;
  if (!metric || !Array.isArray(rows) || rows.length > maxMetricSeries)
    return invalid();
  const stepMs = stepMilliseconds(item.query_parameters.step);
  const start = Date.parse(item.observed_start);
  const end = Date.parse(item.observed_end);
  const series = rows.map((value: unknown, index) => {
    const row = object(value);
    if (
      row.entity_type !== "HOST" ||
      row.entity_id !== item.entity_id ||
      row.host_id !== item.entity_id
    )
      return invalid();
    const m = object(row.measurement);
    if (
      !Array.isArray(m.samples) ||
      m.samples.length > 1000 ||
      m.empty !== (m.samples.length === 0)
    )
      return invalid();
    const samples = parseMetricSamples(m.samples, start, end);
    if (samples.some((point, i) => point.timestamp === samples[i - 1]?.timestamp))
      return invalid();
    return { name: "观测 " + (index + 1), samples };
  });
  return { ...metric, stepMs, series };
}

// ECharts treats "-" as a break. Do not add synthetic timestamps or zeros.
export function hostLineData(
  samples: MetricTrend["series"][number]["samples"],
  stepMs: number | null,
) {
  const data: (number[] | "-")[] = [];
  samples.forEach(({ timestamp, value }, index) => {
    if (index && timestamp - samples[index - 1].timestamp !== stepMs)
      data.push("-");
    data.push([timestamp, value]);
  });
  return data;
}
