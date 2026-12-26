import { isID, object } from "./investigation";

export type MappingScope = {
  project_id: string;
  service_id: string;
  environment: string;
};

export const mappingSources = ["GITHUB", "GRAFANA", "PROMETHEUS", "LOKI", "RUNTIME"];

export function canInspect(
  scope: MappingScope,
  location: Pick<Location, "protocol" | "hostname">,
) {
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(location.hostname);
  return (
    (location.protocol === "https:" || (location.protocol === "http:" && local)) &&
    isID(scope.project_id) &&
    isID(scope.service_id) &&
    /^[a-z0-9][a-z0-9-]{0,31}$/.test(scope.environment)
  );
}

function invalid(): never {
  throw new Error("Invalid mapping response");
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
      source,
      version,
      configured: row.secret_status === "configured",
      templates: row.templates.length,
    };
  });
}
