export const sources = [
  "DEPLOYMENT",
  "GRAFANA",
  "GITHUB",
  "PROMETHEUS",
  "LOKI",
  "RUNTIME",
  "MAPPING",
  "SYSTEM",
] as const;
export const completenessStates = [
  "COMPLETE",
  "PARTIAL",
  "MISSING",
  "EXPIRED",
] as const;
export const isID = (value: string) =>
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(value);

function invalid(): never {
  throw new Error("Invalid API response");
}
export function object(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value))
    return invalid();
  return value as Record<string, unknown>;
}
function text(value: unknown): string {
  return typeof value === "string" ? value : invalid();
}
function id(value: unknown): string {
  const result = text(value);
  return isID(result) ? result.toLowerCase() : invalid();
}
function integer(value: unknown): number {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= 0
    ? value
    : invalid();
}
function boolean(value: unknown): boolean {
  return typeof value === "boolean" ? value : invalid();
}
function list<T>(value: unknown, decode: (item: unknown) => T): T[] {
  if (value === null) return [];
  return Array.isArray(value) ? value.map(decode) : invalid();
}
function choice<T extends string>(value: unknown, options: readonly T[]): T {
  for (const option of options) if (value === option) return option;
  return invalid();
}
function timestamp(value: unknown): string {
  const result = text(value);
  return /^\d{4}-\d{2}-\d{2}T/.test(result) &&
    Number.isFinite(Date.parse(result))
    ? result
    : invalid();
}

export const maxMetricSeries = 10;
const maxMetricSamples = 240;
const maxMetricLabels = 16;
const maxMetricLabelLength = 128;

export type MetricTrend = {
  unit: string;
  series: {
    name: string;
    samples: { timestamp: number; value: number }[];
  }[];
};

export function parseMetricSamples(
  values: unknown[],
  start: number,
  end: number,
) {
  const samples = values.map((sampleValue) => {
    const sample = object(sampleValue);
    const sampleTime = Date.parse(timestamp(sample.timestamp));
    if (
      sampleTime < start ||
      sampleTime > end ||
      typeof sample.value !== "number" ||
      !Number.isFinite(sample.value)
    )
      return invalid();
    return { timestamp: sampleTime, value: sample.value };
  });
  samples.sort((left, right) => left.timestamp - right.timestamp);
  return samples;
}

export function parseMetricTrend(
  value: unknown,
  unitValue: unknown,
  observedStart: string,
  observedEnd: string,
): MetricTrend {
  const summary = object(value);
  if (!Array.isArray(summary.series) || summary.series.length > maxMetricSeries)
    return invalid();
  const unit = text(unitValue);
  if (unit.length > 32) return invalid();
  const start = Date.parse(timestamp(observedStart));
  const end = Date.parse(timestamp(observedEnd));
  if (end < start) return invalid();

  const usedNames = new Map<string, number>();
  const series = summary.series.map((value, index) => {
    const item = object(value);
    const labels = object(item.labels);
    const entries = Object.entries(labels);
    if (entries.length > maxMetricLabels) return invalid();
    for (const [key, label] of entries) {
      if (
        key.length === 0 ||
        key.length > maxMetricLabelLength ||
        typeof label !== "string" ||
        label.length > maxMetricLabelLength
      )
        return invalid();
    }
    if (!Array.isArray(item.samples) || item.samples.length > maxMetricSamples)
      return invalid();

    const baseName = entries.length
      ? entries
          .sort(([left], [right]) => (left < right ? -1 : left > right ? 1 : 0))
          .map(([key, label]) => `${key}=${label}`)
          .join(", ")
      : `序列 ${index + 1}`;
    const nameCount = (usedNames.get(baseName) ?? 0) + 1;
    usedNames.set(baseName, nameCount);
    const name = nameCount === 1 ? baseName : `${baseName} (${nameCount})`;

    const samples = parseMetricSamples(item.samples, start, end);
    return {
      name,
      samples,
    };
  });
  return { unit, series };
}

function contextEntity(value: unknown) {
  const entity = object(value);
  return {
    id: id(entity.id),
    slug: text(entity.slug),
    name: text(entity.name),
  };
}

export const initialList = {
  status: "",
  severity: "",
  service: "",
  cursors: [] as string[],
};

export const investigationStatuses = [
  "RECEIVED",
  "MATCHED",
  "COLLECTING",
  "HYPOTHESIZING",
  "VERIFYING",
  "COMPLETED",
  "INSUFFICIENT_EVIDENCE",
  "FAILED",
] as const;

export const investigationStatusLabels = {
  RECEIVED: "已接收",
  MATCHED: "已匹配",
  COLLECTING: "采集中",
  HYPOTHESIZING: "生成假设中",
  VERIFYING: "验证中",
  COMPLETED: "已完成",
  INSUFFICIENT_EVIDENCE: "证据不足",
  FAILED: "失败",
};

export const severities = [
  "INFO",
  "WARNING",
  "ERROR",
  "CRITICAL",
  "UNKNOWN",
] as const;

// Older API versions only provided the candidate count.
function latestDeployment(value: unknown, count: number) {
  if (value === undefined) return undefined;
  const row = object(value);
  const state = choice(row.state, [
    "confirmed", "tied", "missing", "unconfirmed", "incomplete",
  ] as const);
  const timed = state === "confirmed" || state === "tied";
  if (
    (state === "missing") !== (count === 0) ||
    (state === "tied" && count < 2) ||
    timed !== (row.finished_at !== undefined) ||
    (state !== "confirmed" && row.version !== undefined)
  ) return invalid();
  const raw = row.version === undefined ? undefined : text(row.version);
  // The shared response filter emits both generic and typed markers.
  // Hide the whole label even if only a substring was redacted.
  const version = raw?.match(/\[REDACTED(?: [A-Z0-9_-]+)*\]/) ? undefined : raw;
  if (version !== undefined && !/^[a-zA-Z0-9][a-zA-Z0-9._+-]{0,255}$/.test(version))
    return invalid();
  return {
    state,
    version,
    finished_at: timed ? timestamp(row.finished_at) : undefined,
  };
}

export function parseInvestigationPage(value: unknown) {
  const page = object(value);
  const limit = integer(page.limit);
  if (
    limit < 1 ||
    limit > 50 ||
    !Array.isArray(page.items) ||
    page.items.length > limit
  )
    return invalid();
  const items = page.items.map((value: unknown) => {
    const row = object(value);
    const candidateCount = integer(row.deployment_candidate_count);
    return {
      investigation_id: id(row.investigation_id),
      project_slug: text(row.project_slug),
      service_slug: row.service_slug === null ? null : text(row.service_slug),
      environment: row.environment === null ? null : text(row.environment),
      status: choice(row.status, investigationStatuses),
      severity: choice(row.severity, severities),
      started_at: timestamp(row.started_at),
      duration_ms: row.duration_ms === null ? null : integer(row.duration_ms),
      deployment_candidate_count: candidateCount,
      latest_deployment: latestDeployment(row.latest_deployment, candidateCount),
      report_confidence:
        row.report_confidence === null
          ? null
          : choice(row.report_confidence, [
              "HIGH",
              "MEDIUM",
              "LOW",
              "INCONCLUSIVE",
            ] as const),
    };
  });
  const next =
    page.next_before === undefined ? undefined : id(page.next_before);
  if (
    next &&
    (items.length !== limit || items.at(-1)?.investigation_id !== next)
  )
    return invalid();
  return { items, next };
}

export function parseInvestigationContext(value: unknown) {
  const item = object(value);
  const service = item.service === null ? null : contextEntity(item.service);
  const environment = item.environment === null ? null : text(item.environment);
  const mapping_status = choice(item.mapping_status, [
    "MATCHED",
    "NEEDS_MAPPING",
    "CONFLICT",
  ] as const);
  if (
    (mapping_status === "MATCHED" && (!service || !environment)) ||
    (mapping_status === "CONFLICT" &&
      (service !== null || environment !== null)) ||
    (mapping_status === "NEEDS_MAPPING" && service !== null && !!environment)
  )
    return invalid();
  const alert =
    item.alert === null
      ? null
      : (() => {
          const alert = object(item.alert);
          const starts_at = timestamp(alert.starts_at);
          const ends_at =
            alert.ends_at === null ? null : timestamp(alert.ends_at);
          if (ends_at && Date.parse(ends_at) < Date.parse(starts_at))
            return invalid();
          return {
            id: id(alert.id),
            status: choice(alert.status, [
              "FIRING",
              "RESOLVED",
              "UNKNOWN",
            ] as const),
            severity: choice(alert.severity, severities),
            summary: text(alert.summary),
            starts_at,
            ends_at,
            source_reference: text(alert.source_reference),
          };
        })();
  const started_at = timestamp(item.started_at);
  const completed_at =
    item.completed_at === null ? null : timestamp(item.completed_at);
  if (completed_at && Date.parse(completed_at) < Date.parse(started_at))
    return invalid();
  return {
    investigation_id: id(item.investigation_id),
    incident_id: id(item.incident_id),
    status: choice(item.status, investigationStatuses),
    started_at,
    completed_at,
    project: contextEntity(item.project),
    service,
    environment,
    mapping_status,
    context_gaps: list(item.context_gaps, text),
    alert,
  };
}

export function parseEvidence(value: unknown) {
  const item = object(value);
  const observed_start = timestamp(item.observed_start);
  const observed_end = timestamp(item.observed_end);
  if (Date.parse(observed_end) < Date.parse(observed_start)) return invalid();
  return {
    id: id(item.id),
    investigation_id: id(item.investigation_id),
    source_type: choice(item.source_type, sources),
    entity_type: text(item.entity_type),
    entity_id: item.entity_id === null ? null : text(item.entity_id),
    observed_start,
    observed_end,
    collected_at:
      item.collected_at === null ? null : timestamp(item.collected_at),
    completeness: choice(item.completeness, completenessStates),
    query_text: text(item.query_text),
    raw_reference: text(item.raw_reference),
    query_parameters: object(item.query_parameters),
    value_summary: object(item.value_summary),
    source_timezone: text(item.source_timezone),
    source_time_text: text(item.source_time_text),
    independence_group: text(item.independence_group),
    freshness_seconds:
      item.freshness_seconds === null ? null : integer(item.freshness_seconds),
  };
}
export type Evidence = ReturnType<typeof parseEvidence>;

// Keep the source marker attached to the text until the snapshot is decoded.
function fragment(value: unknown, source: "loki" | "github") {
  const item = object(value);
  if (item.trust !== "untrusted_data" || item.source !== source)
    return invalid();
  return { content: text(item.content), truncated: boolean(item.truncated) };
}

function parseLogs(summary: Record<string, unknown>) {
  if (!Array.isArray(summary.entries) || summary.entries.length > 1000)
    return invalid();
  const entries = summary.entries.map((value: unknown, index: number) => {
    const entry = object(value);
    // Loki snapshots are serialized in UTC. Date would discard sub-ms digits.
    const time = timestamp(entry.timestamp);
    if (
      !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{1,9})?Z$/.test(time) ||
      new Date(time).toISOString().slice(0, 19) !== time.slice(0, 19)
    )
      return invalid();
    const labels = Object.entries(object(entry.labels ?? {}));
    if (labels.length > 64) return invalid();
    return {
      index,
      time,
      labels: labels.map(
        ([key, value]) => key + "=" + JSON.stringify(text(value)),
      ),
      line: fragment(entry.line, "loki"),
      outside:
        entry.outside_time_window === undefined
          ? false
          : boolean(entry.outside_time_window),
    };
  });
  return {
    kind: "logs" as const,
    entries,
    more: boolean(summary.has_more),
    skew: boolean(summary.time_skew),
    partial: boolean(summary.partial),
    empty: boolean(summary.empty),
  };
}

function parseDiff(summary: Record<string, unknown>) {
  if (
    !Array.isArray(summary.changed_files) ||
    summary.changed_files.length > 500 ||
    !Array.isArray(summary.omitted_files)
  )
    return invalid();
  return {
    kind: "diff" as const,
    omitted: summary.omitted_files.length,
    truncated: boolean(summary.truncated),
    diff: summary.diff === undefined ? null : fragment(summary.diff, "github"),
    files: summary.changed_files.map((value: unknown) => {
      const file = object(value);
      return {
        name: text(file.filename),
        additions: integer(file.additions),
        deletions: integer(file.deletions),
        patch: file.patch === undefined ? null : fragment(file.patch, "github"),
      };
    }),
  };
}

export function parseTextEvidence(item: Evidence) {
  if (item.source_type !== "LOKI" && item.source_type !== "GITHUB") return null;
  const summary = item.value_summary;
  try {
    return item.source_type === "LOKI"
      ? parseLogs(summary)
      : parseDiff(summary);
  } catch {
    // An incompatible optional preview must not hide the original record.
    return { kind: "invalid" as const };
  }
}

export function parseNotificationStatus(value: unknown) {
  const data = object(value);
  const hasReport = boolean(data.has_matching_report);
  const channels = ["FEISHU", "WECHAT_WORK"] as const;
  if (
    !Array.isArray(data.channels) ||
    data.channels.length > channels.length ||
    (!hasReport && data.channels.length > 0)
  )
    return invalid();
  const seen = new Set<string>();
  const rows = data.channels.map((entry: unknown) => {
    const row = object(entry);
    const channel = choice(row.channel, channels);
    const version = integer(row.message_version);
    const attempt = integer(row.attempt);
    if (seen.has(channel) || !version || !attempt) return invalid();
    seen.add(channel);
    return {
      channel,
      version,
      attempt,
      canRetry: row.can_retry === true,
      failure: typeof row.failure === "string" ? row.failure : "",
      status: choice(row.status, [
        "PENDING",
        "SENDING",
        "SENT",
        "FAILED",
      ] as const),
      updatedAt: timestamp(row.updated_at),
    };
  });
  return { investigation_id: id(data.investigation_id), hasReport, rows };
}

export function parseEvidenceSummary(value: unknown) {
  const data = object(value);
  if (!Array.isArray(data.sources) || data.sources.length > sources.length)
    return invalid();
  const seen = new Set<string>();
  const rows = data.sources.map((value: unknown) => {
    const row = object(value);
    const source = choice(row.source_type, sources);
    if (seen.has(source)) return invalid();
    seen.add(source);
    const counts = {
      COMPLETE: integer(row.complete),
      PARTIAL: integer(row.partial),
      MISSING: integer(row.missing),
      EXPIRED: integer(row.expired),
    };
    const gaps = integer(row.collection_gaps);
    if (gaps > counts.MISSING || !Object.values(counts).some(Boolean))
      return invalid();
    return { source, counts, gaps };
  });
  return { investigation_id: id(data.investigation_id), rows };
}

function deploymentCoverage(value: unknown) {
  if (value === undefined) return undefined;
  const data = object(value);
  const omitted = integer(data.omitted);
  if (!Array.isArray(data.candidates) || data.candidates.length > 100) return invalid();
  const candidates = list(data.candidates, (value) => {
    const row = object(value);
    const deployment_id = id(row.deployment_id);
    const status = choice(row.status, ["verified", "failed", "unexamined"] as const);
    const reason = text(row.reason);
    const evidence_id = row.evidence_id === undefined ? undefined : id(row.evidence_id);
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(reason) ||
        (status === "verified") !== (reason === "complete_evidence") ||
        (status === "verified" && !evidence_id)) return invalid();
    return { deployment_id, status, reason, evidence_id };
  });
  if (new Set(candidates.map((c) => c.deployment_id)).size !== candidates.length) return invalid();
  if (data.observation === undefined) return { candidates, omitted };
  const plan = object(data.observation);
  const requested_start = timestamp(plan.requested_start);
  const requested_end = plan.requested_end === undefined ? undefined : timestamp(plan.requested_end);
  const start = timestamp(plan.start);
  const end = timestamp(plan.end);
  const end_bound = choice(plan.end_bound, ["current_time", "recovery"] as const);
  const github_skip = plan.github_skip === undefined ? undefined :
    choice(plan.github_skip, ["missing_mapping", "unsupported", "missing_templates"] as const);
  if (Date.parse(start) < Date.parse(requested_start) || Date.parse(start) >= Date.parse(end) ||
      Date.parse(end) - Date.parse(start) > 6 * 3600000 ||
      (requested_end && Date.parse(end) > Date.parse(requested_end)) ||
      (end_bound === "recovery" && requested_end !== end)) return invalid();
  return { candidates, omitted, observation: { requested_start, requested_end, start, end, end_bound, github_skip } };
}

function deploymentMatch(value: unknown) {
  if (value === undefined) return undefined;
  const match = object(value);
  const start = timestamp(match.start);
  const end = timestamp(match.end);
  const duration = Date.parse(end) - Date.parse(start);
  const total = integer(match.total);
  const selected = integer(match.selected);
  const truncated = boolean(match.truncated);
  if (duration <= 0 || duration > 86400000 ||
      selected !== Math.min(total, 100) || truncated !== (selected < total))
    return invalid();
  return { start, end, total, selected, truncated };
}

export function parseTimeline(value: unknown) {
  const page = object(value);
  const investigation_id = id(page.investigation_id);
  const items = list(page.items, (value) => {
    const item = parseEvidence(value);
    if (item.investigation_id !== investigation_id) return invalid();
    return {
      ...item,
      relations: list(object(value).relations, (value) => {
        const relation = object(value);
        return {
          hypothesis_id: id(relation.hypothesis_id),
          stance: choice(relation.stance, ["SUPPORTS", "CONTRADICTS"] as const),
        };
      }),
    };
  });
  const limit = integer(page.limit);
  const offset = integer(page.offset);
  const total = integer(page.total);
  const has_more = boolean(page.has_more);
  if (
    limit < 1 ||
    limit > 100 ||
    offset > 10000 ||
    items.length > limit ||
    items.length > total
  )
    return invalid();
  return { investigation_id, items, total, limit, offset, has_more, match: deploymentMatch(page.deployment_match), coverage: deploymentCoverage(page.deployment_coverage) };
}

function candidateEntityID(entityType: "SERVICE" | "HOST" | "CONTAINER", value: unknown): string {
  const result = text(value);
  if (entityType === "SERVICE") return id(result);
  if (entityType === "HOST") {
    return /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(result) ? result : invalid();
  }
  const containsControl = [...result].some((character) => {
    const code = character.charCodeAt(0);
    return code < 0x20 || code === 0x7f;
  });
  return result.length > 0 && result.length <= 4096 && !containsControl
    ? result
    : invalid();
}

export function parseDiagnosis(value: unknown) {
  const result = object(value);
  return {
    investigation_id: id(result.investigation_id),
    rule_set_version: text(result.rule_set_version),
    status: choice(result.status, [
      "INCONCLUSIVE",
      "CANDIDATES_FOUND",
    ] as const),
    evidence_total: integer(result.evidence_total),
    evidence_limit: integer(result.evidence_limit),
    evidence_truncated: boolean(result.evidence_truncated),
    missing_requirements: list(result.missing_requirements, text),
    candidates: list(result.candidates, (value) => {
      const candidate = object(value);
      const knownLegacyRuleEntities: Record<string, "SERVICE" | "HOST"> = {
        "slow-query-latency-correlation.v1": "SERVICE",
        "container-memory-growth-trend.v1": "SERVICE",
        "configuration-error-log-signal.v1": "SERVICE",
        "host-resource-pressure-signal.v1": "HOST",
      };
      const entity_type = candidate.entity_type === undefined
        ? knownLegacyRuleEntities[text(candidate.rule_id)] ?? invalid()
        : choice(candidate.entity_type, ["SERVICE", "HOST", "CONTAINER"] as const);
      return {
        entity_type,
        rule_id: text(candidate.rule_id),
        fault_type: text(candidate.fault_type),
        entity_id: candidateEntityID(entity_type, candidate.entity_id),
        confidence: choice(candidate.confidence, ["LOW", "MEDIUM", "HIGH"] as const),
        support_evidence_ids: list(candidate.support_evidence_ids, id),
        contradict_evidence_ids: list(candidate.contradict_evidence_ids, id),
        missing_requirements: list(candidate.missing_requirements, text),
        trigger_change:
          candidate.trigger_change === undefined
            ? ""
            : text(candidate.trigger_change),
      };
    }),
  };
}

function failureKind(value: unknown) {
  return value === undefined ? undefined : choice(value, [
    "transient", "permanent", "limit", "permission", "configuration", "missing", "cancelled",
  ] as const);
}

export function parseActivity(value: unknown) {
  const row = object(value);
  if (!Array.isArray(row.calls) || row.calls.length > 40) return invalid();
  const version = row.version === undefined ? undefined : integer(row.version);
  const control = row.control === undefined ? undefined : choice(row.control, ["cancel", "retry"] as const);
  const status = choice(row.status, investigationStatuses);
  // The server checks the sealed report and current alert before offering retry.
  const terminal = status === "COMPLETED" || status === "FAILED" || status === "INSUFFICIENT_EVIDENCE";
  if (control && (!version || (control === "retry") !== terminal))
    return invalid();
  const total = row.evidence_total === undefined ? undefined : integer(row.evidence_total);
  const complete = row.evidence_complete === undefined ? undefined : integer(row.evidence_complete);
  if ((total === undefined) !== (complete === undefined) ||
      (total !== undefined && complete !== undefined && complete > total))
    return invalid();
  return {
    investigation_id: id(row.investigation_id),
    status, version, control, total, complete,
    kind: failureKind(row.failure_kind),
    attempts: integer(row.attempts),
    failure: text(row.failure),
    calls: list(row.calls, (value) => {
      const call = object(value);
      if (!Array.isArray(call.observations) || call.observations.length > 100)
        return invalid();
      return {
        id: id(call.id),
        tool: choice(call.tool, [
          "query_metric_template", "query_log_template", "get_workload_state", "get_code_diff",
        ] as const),
        status: choice(call.status, ["STARTED", "SUCCEEDED", "FAILED"] as const),
        failure: text(call.failure),
        kind: failureKind(call.failure_kind),
        started_at: timestamp(call.started_at),
        duration_ms: call.duration_ms === null ? null : integer(call.duration_ms),
        observations: list(call.observations, (value) => {
          const item = object(value);
          return {
            id: id(item.id),
            source: choice(item.source, sources),
            completeness: choice(item.completeness, completenessStates),
          };
        }),
      };
    }),
  };
}

// Project only known states and reason codes into the report and its export.
function modelDecision(value: unknown) {
  if (value === undefined) return undefined;
  const review = object(value);
  const status = choice(review.status, ["accepted","abstained","degraded"] as const);
  if (!Array.isArray(review.reasons)) return invalid();
  const reasons = list(review.reasons, text).map((code) =>
    ["rate_limited", "timeout", "invalid_reference", "invalid_output", "input_budget",
      "output_budget", "time_budget", "interrupted", "confidence_capped", "duplicate_merged",
      "unsafe_input", "invalid_context", "unavailable"].includes(code) ? code : "unknown"
  );
  return { status, reasons };
}

export function parseDiagnosisReport(value: unknown) {
  const row = object(value);
  const statuses = ["CANDIDATES_FOUND", "INCONCLUSIVE"] as const;
  const status = choice(row.status, statuses);
  const analysisStatus = choice(row.analysis_status, statuses);
  const total = integer(row.evidence_total);
  const limit = integer(row.evidence_limit);
  const truncated = boolean(row.evidence_truncated);
  const signals = integer(row.signal_total);
  const eligible = integer(row.eligible_total);
  const policy = text(row.proof_policy_version);
  const count = truncated ? 0 : total;
  if (
    limit !== 100 || truncated !== (total > limit) ||
    !Array.isArray(row.input_evidence) || row.input_evidence.length !== count ||
    !Array.isArray(row.timeline) || row.timeline.length !== count ||
    !Array.isArray(row.candidates) || row.candidates.length !== Math.min(3, eligible) ||
    eligible > signals || (!count && signals > 0) ||
    (status === "CANDIDATES_FOUND") !== (eligible > 0) ||
    (analysisStatus === "CANDIDATES_FOUND") !== (signals > 0)
  ) return invalid();

  const inputs = list(row.input_evidence, (value) => {
    const item = object(value);
    const version = item.runtime_mapping_version;
    const source = item.source_mapping_type;
    const sourceVersion = item.source_mapping_version;
    if ((source === undefined) !== (sourceVersion === undefined)) return invalid();
    return {
      evidence_id: id(item.evidence_id),
      source_mapping_type: source === undefined ? undefined : choice(source, ["PROMETHEUS", "LOKI", "GITHUB"] as const),
      source_mapping_version: sourceVersion === undefined ? undefined : integer(sourceVersion) || invalid(),
      runtime_mapping_version: version === undefined ? undefined : integer(version) || invalid(),
    };
  });
  const members = new Set(inputs.map((item) => item.evidence_id));
  if (members.size !== count) return invalid();
  function reference(value: unknown) {
    const key = id(value);
    return members.has(key) ? key : invalid();
  }
  const timeline = list(row.timeline, (value) => {
    const item = object(value);
    const start = timestamp(item.observed_start);
    const end = timestamp(item.observed_end);
    if (Date.parse(end) < Date.parse(start)) return invalid();
    return {
      evidence_id: reference(item.evidence_id),
      source_type: choice(item.source_type, sources),
      completeness: choice(item.completeness, completenessStates),
      observed_start: start,
      observed_end: end,
    };
  });
  const sourceByID = new Map(timeline.map((item) => [item.evidence_id, item.source_type]));
  if (sourceByID.size !== count) return invalid();
  for (const input of inputs) {
    const source = sourceByID.get(input.evidence_id);
    if (source === "RUNTIME") {
      if (input.source_mapping_type === "GITHUB") return invalid();
    } else if (input.runtime_mapping_version !== undefined ||
      (input.source_mapping_type !== undefined && input.source_mapping_type !== source)) {
      return invalid();
    }
  }

  const hypothesis_version = row.hypothesis_version === undefined ? undefined :
    choice(row.hypothesis_version, ["v1"] as const);
  const coverage = deploymentCoverage(row.deployment_coverage);
  function assessment(value: unknown) {
    const check = object(value);
    return {
      obligation_id: text(check.obligation_id),
      status: choice(check.status, ["satisfied", "missing", "contradicted"] as const),
      evidence_ids: list(check.evidence_ids, reference),
    };
  }
  function hypothesis(value: unknown, support: string[], counter: string[], fault: string,
    assessments: ReturnType<typeof assessment>[]) {
    if (!hypothesis_version) return value === undefined ? undefined : invalid();
    const h = object(value);
    function citations(raw: unknown, allowCounter = false) {
      const ids = list(raw, reference);
      if (new Set(ids).size !== ids.length ||
          ids.some((ref) => !support.includes(ref) && !(allowCounter && counter.includes(ref)))) return invalid();
      return ids;
    }
    const affected_scope = choice(h.affected_scope, ["unknown", "single_container", "multi_instance", "service_wide"] as const);
    const trigger_change = choice(h.trigger_change, ["unknown", "sql_change_associated", "configuration_change_associated"] as const);
    const deployment_id = h.deployment_id === undefined ? undefined : id(h.deployment_id);
    const entity_evidence_ids = citations(h.entity_evidence_ids);
    const mechanism_evidence_ids = citations(h.mechanism_evidence_ids);
    const scope_evidence_ids = citations(h.scope_evidence_ids, true);
    const change_evidence_ids = citations(h.change_evidence_ids);
    if (!entity_evidence_ids.length || !mechanism_evidence_ids.length ||
        (affected_scope === "unknown") !== !scope_evidence_ids.length) return invalid();
    if (trigger_change === "unknown") {
      if (deployment_id || change_evidence_ids.length) return invalid();
    } else {
      const sources = change_evidence_ids.map((ref) => sourceByID.get(ref));
      const obligation = trigger_change === "sql_change_associated" ? "relevant_deployment_change" : "matching_configuration_change";
      const check = assessments.find((item) => item.obligation_id === obligation);
      if (check?.status !== "satisfied" || check.evidence_ids.length !== change_evidence_ids.length ||
          change_evidence_ids.some((ref) => !check.evidence_ids.includes(ref) ||
            timeline.find((item) => item.evidence_id === ref)?.completeness !== "COMPLETE")) return invalid();
      if (!deployment_id || counter.length || !sources.includes("DEPLOYMENT") || !sources.includes("GITHUB") ||
          fault !== (trigger_change === "sql_change_associated" ? "DATABASE_PERFORMANCE" : "CONFIGURATION_ERROR_LOG_SIGNAL") ||
          (coverage && (coverage.omitted || coverage.candidates.length !== 1 ||
            coverage.candidates[0].status !== "verified" || coverage.candidates[0].deployment_id !== deployment_id ||
            coverage.candidates[0].evidence_id !== change_evidence_ids.find((ref) => sourceByID.get(ref) === "GITHUB")))) return invalid();
    }
    return { affected_scope, trigger_change, deployment_id, entity_evidence_ids,
      mechanism_evidence_ids, scope_evidence_ids, change_evidence_ids };
  }

  const candidates = list(row.candidates, (value) => {
    const candidate = object(value);
    const entity = choice(candidate.entity_type, ["SERVICE", "HOST", "CONTAINER"] as const);
    const confidence = choice(candidate.confidence, ["LOW", "MEDIUM", "HIGH"] as const);
    const fault = text(candidate.fault_type);
    const proof = object(candidate.proof);
    const groups = list(proof.independent_source_groups, text);
    const support = list(proof.support_evidence_ids, reference);
    const counter = list(proof.contradict_evidence_ids, reference);
    if (
      proof.policy_version !== policy || proof.confidence !== confidence ||
      proof.fault_type !== fault || proof.independent_source_group_count !== groups.length ||
      !support.length || !Array.isArray(proof.assessments) || !proof.assessments.length
    ) return invalid();
    const assessments = list(proof.assessments, assessment);
    return {
      hypothesis: hypothesis(candidate.hypothesis, support, counter, fault, assessments),
      entity_type: entity,
      entity_id: candidateEntityID(entity, candidate.entity_id),
      rule_id: text(candidate.rule_id),
      fault_type: fault,
      confidence,
      mechanism: candidate.mechanism === undefined ? undefined : text(candidate.mechanism),
      trigger_change: candidate.trigger_change === undefined ? undefined : text(candidate.trigger_change),
      missing_requirements: list(candidate.missing_requirements, text),
      review: text(candidate.review),
      proof: {
        confidence, fault_type: fault, policy_version: policy,
        independent_source_groups: groups,
        independent_source_group_count: groups.length,
        support_evidence_ids: support,
        contradict_evidence_ids: counter,
        explanation: text(proof.explanation),
        reasons: list(proof.reasons, text),
        assessments,
      },
    };
  });
  return {
    investigation_id: id(row.investigation_id),
    report_id: row.report_id === undefined ? undefined : id(row.report_id),
    hypothesis_version, deployment_coverage: coverage,
    report_version: choice(row.report_version, ["v1"] as const),
    rule_set_version: text(row.rule_set_version),
    threshold_version: text(row.threshold_version),
    proof_policy_version: policy,
    analysis_status: analysisStatus, status, summary: text(row.summary),
    model_review: modelDecision(row.model_review),
    signal_total: signals, eligible_total: eligible,
    evidence_total: total, evidence_limit: limit, evidence_truncated: truncated,
    recovery_gaps: row.recovery_gaps === undefined ? undefined :
      list(row.recovery_gaps, text).filter((code) =>
        /^(no_deployment|deployment_unavailable|multiple_deployments|deployment_comparison_incomplete|deployment_source_conflict|(deployment|grafana|github|prometheus|loki|runtime|mapping|system)_(partial|missing|expired))$/.test(code)),
    excluded_reasons: list(row.excluded_reasons, text),
    missing_requirements: list(row.missing_requirements, text),
    input_evidence: inputs, timeline, candidates,
  };
}

export class APIError extends Error {
  readonly status: number;

  constructor(status: number) {
    super("Read request failed");
    this.status = status;
  }
}

export async function readAPI<T>(
  url: string,
  decode: (value: unknown) => T,
  signal: AbortSignal,
): Promise<T> {
  const response = await fetch(url, { signal });
  if (!response.ok) throw new APIError(response.status);
  const envelope: unknown = await response.json();
  return decode(object(envelope).data);
}

export function safeSourceURL(reference: string): string | null {
  try {
    const url = new URL(reference);
    if (
      !/^https?:\/\//i.test(reference) ||
      !["http:", "https:"].includes(url.protocol) ||
      url.username ||
      url.password
    )
      return null;
    return url.href;
  } catch {
    return null;
  }
}
