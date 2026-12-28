import type { parseTimeline } from "./investigation";

type Coverage = ReturnType<typeof parseTimeline>["coverage"];
const labels = { verified: "已核验", failed: "失败", unexamined: "未检查" };
const reasons = new Map([
  ["complete_evidence", "GitHub 证据完整"],
  ["partial_evidence", "GitHub 证据不完整"],
  ["missing_evidence", "缺少匹配该部署与提交的证据"],
  ["missing_mapping", "未配置 GitHub 映射"],
  ["unsupported", "未启用 GitHub 连接器"],
  ["missing_templates", "未授权完整模板"],
  ["missing_revision", "缺少可核验的提交"],
  ["candidate_limit", "超过单次 4 个部署的核验上限"],
  ["agent_budget_exhausted", "调查预算耗尽"],
  ["agent_cancelled", "调查已取消"],
  ["rate_limited", "GitHub 限流"],
  ["timeout", "查询超时"],
  ["result_limit", "结果超出证据上限"],
  ["not_started", "尚未发起查询"],
  ["in_progress", "正在查询"],
]);

function utc(value: string) {
  return value.endsWith("Z") ? value.slice(0, -1).replace("T", " ") : new Date(value).toISOString();
}

export default function DeploymentCoverage({ coverage }: { coverage: Coverage }) {
  if (!coverage) return null;
  const { candidates, omitted, observation } = coverage;
  const verified = candidates.filter((c) => c.status === "verified").length;
  const failed = candidates.filter((c) => c.status === "failed").length;
  const unchecked = candidates.length - verified - failed + omitted;
  return (
    <div className="deployment-coverage">
      {observation && (
        <>
          <p className="muted">请求观测时段 · UTC {utc(observation.requested_start)} 至 {observation.requested_end ? utc(observation.requested_end) : "告警恢复后 5 分钟（尚未恢复）"}</p>
          <p>实际观测时段 · UTC {utc(observation.start)} 至 {utc(observation.end)}
            （{observation.end_bound === "recovery" ? "截至恢复后 5 分钟" : "截至采集时刻"}
            {observation.start !== observation.requested_start && "，仅保留最近 6 小时"}，各来源可能进一步缩短）</p>
        </>
      )}
      {candidates.length + omitted > 0 && (
        <>
          <p>GitHub 已核验 {verified} · 失败 {failed} · 未检查 {unchecked}</p>
          {failed + unchecked > 0 && <p className="notice">核验未覆盖全部部署，不能唯一归因于某个部署。</p>}
          <details>
            <summary>逐项核验</summary>
            {candidates.map((item) => (
              <p key={item.deployment_id}>
                <span className="mono">{item.deployment_id}</span>{" "}
                {labels[item.status]} · {reasons.get(item.reason) ?? item.reason}
              </p>
            ))}
            {omitted > 0 && <p>另有 {omitted} 个部署超出匹配上限，未进入核验列表。</p>}
          </details>
        </>
      )}
    </div>
  );
}
