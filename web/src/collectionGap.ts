import type { Evidence } from "./investigation";

// Keep operator guidance local. Remote error text is never treated as advice.
const failures = new Map<string, [string, string]>([
  ["timeout", ["查询超时", "核对查询时间窗和数据源响应时间。"]],
  ["rate_limited", ["请求被限流", "核对采集时段的请求频率和数据源配额。"]],
  ["permission_denied", ["权限不足", "核对采集账号对目标资源的只读权限。"]],
  ["unavailable", ["数据源不可用", "核对采集时段的数据源状态和网络连通性。"]],
  ["invalid_response", ["响应异常", "核对数据源的响应格式和查询模板版本。"]],
  [
    "request_rejected",
    ["请求被拒绝", "核对查询范围、模板授权和出站访问策略。"],
  ],
  ["missing_mapping", ["缺少映射", "核对服务、环境和依赖数据源的映射。"]],
  [
    "collector_not_implemented",
    ["采集器未实现", "核对当前 Worker 版本支持的采集器。"],
  ],
  [
    "missing_revision",
    ["缺少提交版本", "核对部署候选是否记录了有效的提交 SHA。"],
  ],
  ["result_limit", ["结果超限", "核对候选数量和采集结果的大小限制。"]],
  ["unknown", ["原因未知", "请结合观测时间和证据 ID 核对采集记录。"]],
]);

const unverified = {
  title: "采集缺口 · 原因待核对",
  code: undefined,
  advice: "无法确认失败原因，请核对下方查询参数和观测摘要。",
};

export function collectionGap(item: Evidence) {
  const summary = item.value_summary;
  if (
    item.completeness !== "MISSING" ||
    summary.kind !== "collection_gap" ||
    !["PROMETHEUS", "LOKI", "GITHUB", "RUNTIME"].includes(item.source_type)
  )
    return null;

  // Older summaries can omit both template fields. Never mix conflicting versions.
  const query = item.query_parameters;
  if (
    summary.template_id !== undefined ||
    summary.template_version !== undefined
  ) {
    if (
      typeof summary.template_id !== "string" ||
      !summary.template_id.startsWith(item.source_type.toLowerCase() + ".") ||
      summary.template_id !== query.template_id ||
      typeof summary.template_version !== "number" ||
      !Number.isSafeInteger(summary.template_version) ||
      summary.template_version < 1 ||
      summary.template_version !== query.template_version
    )
      return unverified;
  }
  const code = summary.reason_code;
  if (typeof code !== "string") return unverified;
  const failure = failures.get(code);
  if (!failure) return unverified;
  const [reason, advice] = failure;
  return { title: "采集缺口 · " + reason, code, advice };
}
