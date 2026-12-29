import { slugPattern, type Entry } from "./directoryData";
import { isID, object } from "./investigation";

const severityLabels = {
  INFO: "提示", WARNING: "警告", ERROR: "错误", CRITICAL: "严重", UNKNOWN: "级别未知",
};

function uuid(value: unknown) {
  if (typeof value !== "string" || !isID(value) || value !== value.toLowerCase() ||
    value[14] !== "4" || !"89ab".includes(value[19])) throw new Error();
  return value;
}

function hint(value: unknown, pattern: RegExp) {
  if (value === "[REDACTED]") return "";
  if (typeof value !== "string" || (value !== "" && !pattern.test(value))) throw new Error();
  return value;
}

function pendingItem(raw: unknown) {
  const row = object(raw);
  const { project, starts_at, version, severity } = row;
  if (typeof project !== "string" || !slugPattern.test(project) ||
    typeof version !== "number" || !Number.isSafeInteger(version) || version < 1 ||
    typeof severity !== "string" || !Object.hasOwn(severityLabels, severity) ||
    typeof starts_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,9})?(?:Z|[+-]\d\d:\d\d)$/.test(starts_at) ||
    !Number.isFinite(Date.parse(starts_at))) throw new Error();
  return {
    id: uuid(row.alert_id), incident: uuid(row.incident_id), projectID: uuid(row.project_id), project, version,
    severity: severityLabels[severity as keyof typeof severityLabels],
    start: new Date(starts_at).toISOString(),
    name: hint(row.alert_name, /^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/),
    service: hint(row.service_hint, slugPattern),
    environment: hint(row.environment_hint, /^[a-z0-9][a-z0-9-]{0,31}$/),
  };
}
export type Pending = ReturnType<typeof pendingItem>;

export function pendingPage(raw: unknown, after: string) {
  const { items, next_after } = object(raw);
  if (!Array.isArray(items) || items.length > 50 || typeof next_after !== "string") throw new Error();
  let last = after;
  const incidents = new Set<string>();
  const rows = items.map((item: unknown) => {
    const row = pendingItem(item);
    if (row.id <= last || incidents.has(row.incident)) throw new Error();
    last = row.id;
    incidents.add(row.incident);
    return row;
  });
  if (next_after && (rows.length !== 50 || next_after !== last)) throw new Error();
  return { rows, next: next_after };
}

export function confirmedInvestigation(raw: unknown, row: Pending, target: Entry, environment: unknown) {
  const data = object(raw);
  if (data.alert_id !== row.id || data.incident_id !== row.incident || data.project_id !== row.projectID ||
    data.service_id !== target.id || data.environment !== environment ||
    !Number.isSafeInteger(data.version) || data.version !== row.version + 1) throw new Error();
  return uuid(data.investigation_id);
}
