import { isID, object } from "./investigation";

export type MappingScope = {
  project_id: string;
  service_id: string;
  environment: string;
};

export const mappingSources = ["GITHUB", "GRAFANA", "PROMETHEUS", "LOKI", "RUNTIME"];

export function secureAdminOrigin(location: Pick<Location, "protocol" | "hostname">) {
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  return location.protocol === "https:" || (location.protocol === "http:" && local);
}

export function canInspect(
  scope: MappingScope,
  location: Pick<Location, "protocol" | "hostname">,
) {
  return (
    secureAdminOrigin(location) &&
    isID(scope.project_id) &&
    isID(scope.service_id) &&
    /^[a-z0-9][a-z0-9-]{0,31}$/.test(scope.environment)
  );
}

function invalid(): never {
  throw new Error("Invalid mapping response");
}

// Match ValidateRuntimeLabels, including Go's Unicode whitespace rules.
// Keep only fixed messages in UI state, never label values or unknown names.
const composeLabels = ["project", "service", "env", "host_id", "container_id"];

function checkRuntimeLabels(row: Record<string, unknown>) {
  const unavailable = "无法核对运行时标签。";
  if (row.runtime_type === "kubernetes") return "当前版本不支持 Kubernetes 运行时诊断。";
  if (row.runtime_type !== "docker-compose") return unavailable;

  let labels: Record<string, unknown>;
  try {
    const raw = object(row.public_settings).runtime_labels;
    // The API omits runtime_labels for an empty draft.
    labels = raw === undefined ? {} : object(raw);
  } catch {
    return unavailable;
  }
  if (Object.values(labels).some((value) => typeof value !== "string")) return unavailable;

  const missing = composeLabels.filter((name) => {
    const value = labels[name];
    return typeof value !== "string" || /^\p{White_Space}*$/u.test(value);
  });
  const extra = Object.keys(labels).some((name) => !composeLabels.includes(name));
  if (missing.length)
    return "Compose 缺少标签：" + missing.join("、") + "。" + (extra ? "含不支持的标签。" : "");
  return extra ? "Compose 含不支持的标签。" : "Compose 必需标签已填齐。";
}

// A scope has at most one active mapping per source. Never show a partial list.
export function parseMappings(value: unknown, scope: MappingScope) {
  const page = object(value);
  if (
    page.next_cursor !== "" ||
    !Array.isArray(page.items) ||
    page.items.length > mappingSources.length
  )
    return invalid();

  const seen = new Set<string>();
  return page.items.map((raw: unknown) => {
    const row = object(raw);
    const source = row.source_type;
    const version = row.version;
    if (
      row.project_id !== scope.project_id ||
      row.service_id !== scope.service_id ||
      row.environment !== scope.environment ||
      typeof source !== "string" ||
      !mappingSources.includes(source) ||
      seen.has(source) ||
      typeof version !== "number" ||
      !Number.isSafeInteger(version) ||
      version < 1 ||
      (row.secret_status !== "configured" && row.secret_status !== "not_configured") ||
      !Array.isArray(row.templates) ||
      row.templates.some((template: unknown) => object(template).source !== source)
    )
      return invalid();
    seen.add(source);
    return {
      id: typeof row.id === "string" && isID(row.id) ? row.id : undefined,
      source,
      version,
      configured: row.secret_status === "configured",
      templates: row.templates.length,
      labelCheck: source === "RUNTIME" ? checkRuntimeLabels(row) : undefined,
    };
  });
}
