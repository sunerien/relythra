import { object } from "./investigation";
import { slugPattern } from "./directoryData";
import { mappingSources, parseMappings, type MappingScope } from "./mappingInspection";

export type Options = MappingScope & {
  project: string;
  service: string;
  templates: Record<string, string[]>;
};
const identity = /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$/;
const repository = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}\/[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99}$/;

function invalid(): never {
  throw new Error("Invalid mapping configuration");
}

function endpoint(value: unknown) {
  if (typeof value !== "string" || !/^https?:\/\/[a-zA-Z0-9._:[\]-]+\/?$/.test(value) ||
    value.endsWith(":") || value.endsWith(":/")) return invalid();
  const url = new URL(value);
  if (!url.hostname || url.port === "0") return invalid();
  return value;
}

function parseOptions(value: unknown, scope: MappingScope): Options {
  const raw = object(value);
  if (raw.project_id !== scope.project_id || raw.service_id !== scope.service_id ||
    raw.environment !== scope.environment || typeof raw.project !== "string" || !slugPattern.test(raw.project) ||
    typeof raw.service !== "string" || !slugPattern.test(raw.service)) return invalid();
  const templates: Record<string, string[]> = {};
  for (const source of mappingSources) {
    const ids = object(raw.templates)[source];
    if (!Array.isArray(ids) || !ids.length || ids.length > 100 || new Set(ids).size !== ids.length ||
      ids.some((id: unknown) => typeof id !== "string" || !id.startsWith(source.toLowerCase() + ".") ||
        !/^[a-z0-9_.]{1,100}$/.test(id))) return invalid();
    templates[source] = ids;
  }
  return { ...scope, project: raw.project, service: raw.service, templates };
}

export function parseSetup(value: unknown, scope: MappingScope) {
  const raw = object(value);
  const options = parseOptions(raw.configuration, scope);
  const items = raw.items as unknown[];
  const ids = new Set<string>();
  const rows = parseMappings(raw, scope).map((summary, index) => {
    const row = object(items[index]);
    if (!summary.id || ids.has(summary.id) || "secret_ref" in row) return invalid();
    ids.add(summary.id);
    const settings = object(row.public_settings);
    const repo = settings.repository ?? "";
    if (typeof repo !== "string" || (summary.source === "GITHUB" ? !repository.test(repo) : repo !== ""))
      return invalid();
    const templates = (row.templates as unknown[]).map((item) => {
      const id = object(item).id;
      return typeof id === "string" && options.templates[summary.source].includes(id) ? id : invalid();
    });
    if (new Set(templates).size !== templates.length) return invalid();
    const labels = object(settings.runtime_labels ?? {});
    const runtime = summary.source === "RUNTIME";
    if (runtime ? row.runtime_type !== "docker-compose" && row.runtime_type !== "kubernetes" : row.runtime_type !== undefined)
      return invalid();
    const label = (name: string) => {
      const v = labels[name];
      return typeof v === "string" && identity.test(v) ? v : "";
    };
    const mismatched = runtime && (labels.project !== options.project || labels.service !== options.service
      || labels.env !== scope.environment || !label("host_id") || !label("container_id") || Object.keys(labels).length !== 5);
    return {
      ...summary, id: summary.id, endpoint: endpoint(settings.endpoint), repository: repo,
      templateIDs: templates, host: label("host_id"), container: label("container_id"),
      mismatched, unsupported: row.runtime_type === "kubernetes",
    };
  });
  return { options, rows };
}

export type EditableMapping = ReturnType<typeof parseSetup>["rows"][number];

export function publicMapping(form: FormData, source: string, scope: MappingScope, options: Options, row?: EditableMapping) {
  const field = (name: string) => String(form.get(name) ?? "").trim();
  const runtime = source === "RUNTIME";
  const templates = runtime ? options.templates.RUNTIME : form.getAll("template").map(String);
  if (!mappingSources.includes(source) || !templates.length || new Set(templates).size !== templates.length ||
    templates.some((id) => !options.templates[source].includes(id))) return invalid();
  const target = endpoint(field("endpoint"));
  const repo = field("repository");
  if ((source === "GITHUB" && !repository.test(repo)) ||
    (row?.configured && (row.endpoint !== target || row.repository !== repo))) return invalid();
  const host = field("host_id");
  const container = field("container_id");
  if (runtime && (!identity.test(host) || !identity.test(container))) return invalid();
  return {
    ...scope, source_type: source, public_only: true,
    ...(row ? { expected_version: row.version } : {}),
    ...(runtime ? { runtime_type: "docker-compose" } : {}),
    template_ids: templates,
    public_settings: {
      endpoint: target,
      ...(source === "GITHUB" ? { repository: repo } : {}),
      ...(runtime ? { runtime_labels: {
        project: options.project, service: options.service, env: scope.environment,
        host_id: host, container_id: container,
      } } : {}),
    },
  };
}

export function verifySaved(
  value: unknown, scope: MappingScope, options: Options,
  sent: Record<string, unknown> | undefined, previous?: EditableMapping,
) {
  const [row] = parseSetup({ configuration: options, items: [value], next_cursor: "" }, scope).rows;
  const settings = object(sent?.public_settings);
  const labels = object(settings.runtime_labels ?? {});
  const ids = sent?.template_ids;
  if (row.version !== (previous?.version ?? 0) + 1 || (previous && row.id !== previous.id) ||
    row.source !== sent?.source_type || row.configured !== Boolean(previous?.configured) ||
    row.endpoint !== settings.endpoint || row.repository !== (settings.repository ?? "") ||
    row.mismatched || row.unsupported || row.host !== (labels.host_id ?? "") ||
    row.container !== (labels.container_id ?? "") || !Array.isArray(ids) ||
    row.templateIDs.length !== ids.length || row.templateIDs.some((id) => !ids.includes(id))) return invalid();
  return row;
}
