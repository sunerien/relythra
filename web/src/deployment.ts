import { isID, parseTimeline, type Evidence } from "./investigation";

export const deploymentPageSize = 5;
export const maxDeploymentOffset = 10000;

const statuses = {
  PENDING: "等待部署",
  IN_PROGRESS: "部署中",
  SUCCEEDED: "部署成功",
  FAILED: "部署失败",
  ROLLED_BACK: "已回滚",
  UNKNOWN: "状态未知",
};

const consistency = {
  MATCHED: "来源一致",
  UNVERIFIED: "来源待核验",
  SOURCE_CONFLICT: "来源冲突",
};

const conflictFields = {
  version: "版本号",
  commit_sha: "Commit",
  image_digest: "镜像摘要",
};

// Historical snapshots can outlive changes to the deployment summary format.
// Keep their Evidence IDs accessible even when the summary cannot be verified.
function summary(item: Evidence) {
  const eventID = item.query_parameters.deployment_event_id;
  const {
    version,
    status,
    environment,
    event_version,
    commit_sha,
    finished,
    source_consistency,
    source_conflicts,
  } = item.value_summary;
  if (
    item.entity_type !== "SERVICE" ||
    !item.entity_id ||
    !isID(item.entity_id) ||
    typeof eventID !== "string" ||
    !isID(eventID) ||
    item.independence_group !== "deployment:" + eventID ||
    typeof version !== "string" ||
    !version.trim() ||
    typeof environment !== "string" ||
    !environment.trim() ||
    typeof event_version !== "number" ||
    !Number.isSafeInteger(event_version) ||
    event_version < 1 ||
    typeof commit_sha !== "string" ||
    !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(commit_sha) ||
    typeof status !== "string" ||
    !Object.hasOwn(statuses, status) ||
    typeof finished !== "boolean" ||
    typeof source_consistency !== "string" ||
    !Object.hasOwn(consistency, source_consistency) ||
    !Array.isArray(source_conflicts) ||
    source_conflicts.some(
      (field) =>
        typeof field !== "string" || !Object.hasOwn(conflictFields, field),
    ) ||
    (source_consistency === "SOURCE_CONFLICT"
      ? !source_conflicts.length
      : source_conflicts.length !== 0)
  )
    return null;
  return {
    eventID,
    version,
    environment,
    finished,
    revision: event_version,
    commit: commit_sha,
    status: statuses[status as keyof typeof statuses],
    consistency: consistency[source_consistency as keyof typeof consistency],
    conflicts: source_conflicts
      .map((field) => conflictFields[field as keyof typeof conflictFields])
      .join("、"),
    warning: source_consistency !== "MATCHED",
  };
}

export function parseDeploymentPage(value: unknown, offset: number) {
  if (
    !value ||
    typeof value !== "object" ||
    !("items" in value) ||
    !Array.isArray(value.items) ||
    value.items.length > deploymentPageSize
  )
    throw new Error("Invalid deployment items");
  const page = parseTimeline(value);
  const expected = Math.min(
    deploymentPageSize,
    Math.max(0, page.total - offset),
  );
  const hasMore = offset + expected < page.total;
  if (
    page.limit !== deploymentPageSize ||
    page.offset !== offset ||
    page.items.length !== expected ||
    page.has_more !== hasMore ||
    page.items.some((item) => item.source_type !== "DEPLOYMENT") ||
    new Set(page.items.map((item) => item.id)).size !== expected
  )
    throw new Error("Invalid deployment timeline");
  return {
    investigation_id: page.investigation_id,
    total: page.total,
    match: page.match,
    coverage: page.coverage,
    hasMore: page.has_more,
    items: page.items.map((item) => ({
      id: item.id,
      start: item.observed_start,
      end: item.observed_end,
      completeness: item.completeness,
      facts: summary(item),
    })),
  };
}
