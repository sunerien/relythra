import DeploymentCoverage from "./DeploymentCoverage";
import { parseDiagnosisReport } from "./investigation";
import { useReadResource } from "./useReadResource";

type Report = ReturnType<typeof parseDiagnosisReport>;
type Props = {
  id: string;
  onSelect: (id: string, opener: HTMLButtonElement) => void;
};

const faults = new Map([
  ["HOST_DISK_CAPACITY_PRESSURE", "宿主机磁盘空间不足"],
  ["DATABASE_PERFORMANCE", "慢 SQL"],
  ["CONFIGURATION_ERROR_LOG_SIGNAL", "配置错误"],
  ["CONTAINER_MEMORY_GROWTH_SIGNAL", "容器内存增长"],
  ["HOST_RESOURCE_PRESSURE_SIGNAL", "宿主机资源压力"],
]);

const mechanisms = new Map([
  ["An invalid timeout setting may explain the repeated configuration errors.", "超时配置值无效，可能导致同一版本反复报告配置错误。"],
  ["A query plan regression after the lookup predicate changed may explain the latency increase.", "查询条件改变后，执行计划可能退化，导致延迟升高。"],
  ["Retained memory may explain the growth that cleared after the container started again.", "容器重新启动后内存占用回落，此前的持续增长可能来自内存滞留。"],
  ["Low available bytes on app-data may prevent writes by multiple services.", "app-data 挂载点的可用空间不足，可能导致多个服务无法写入。"],
  ["Slow database queries may increase request latency.", "数据库查询变慢可能延长请求耗时。"],
  ["Sustained container memory growth may exhaust available memory.", "容器内存持续增长可能耗尽可用内存。"],
  ["Missing or invalid configuration may prevent normal service operation.", "配置缺失或值无效可能导致服务无法正常运行。"],
  ["Host resource contention may disrupt workloads on the same host.", "宿主机资源争用可能影响同机运行的服务。"],
]);

// Only translate known, fixed recommendations. Preserve new API text verbatim.
const reviews = new Map([
  [
    "Check the changed timeout against the deployed parser and repeated invalid-value errors for the same key and release.",
    "对照已部署版本的解析规则，核对改动的超时值和同一配置键反复出现的无效值错误。",
  ],
  [
    "Compare execution plans and expression indexes for the old and case-folded predicates. Neither the plan nor index coverage was observed.",
    "对比原查询与转换大小写后查询的执行计划和表达式索引。当前证据未包含实际计划或索引覆盖情况。",
  ],
  [
    "Compare heap profiles, cache size and traffic across the start change. A memory reset alone cannot prove a leak.",
    "对比重启前后的堆分析、缓存大小和流量。仅凭内存回落无法证明泄漏。",
  ],
  [
    "Compare available bytes with ENOSPC events on the same host and mount. Check inode and quota limits.",
    "对照同一宿主机和挂载点的可用字节数与 ENOSPC 写入错误，核对 inode 余量和配额限制。",
  ],
  [
    "Compare query latency and slow logs with request volume and host pressure in the same window.",
    "对照同一时段的查询延迟、慢查询日志、请求量和宿主机负载。",
  ],
  [
    "Compare container memory with healthy peers and check whether growth preceded the restart or OOM window.",
    "与健康实例对比容器内存，核对增长是否早于重启或 OOM 窗口。",
  ],
  [
    "Check whether the deployed configuration changed the key named in repeated startup errors.",
    "检查本次发布是否更改了启动报错中反复出现的配置项。",
  ],
  [
    "Compare host pressure and affected instances with healthy peers and competing code changes.",
    "对比受影响实例与健康实例的宿主机负载，并核对同期代码变更。",
  ],
]);

function gapLabel(code: string) {
  if (code === "no_deployment") return "未记录部署，请核对该服务在调查时段内的发布记录，暂不能归因于发布";
  if (code === "deployment_unavailable") return "部署证据不可用，请核对完整时间线和发布记录后再判断关联";
  if (code === "deployment_comparison_incomplete") return "部署核验未完成";
  if (code === "multiple_deployments") return "多个部署候选，请逐项核对时间和版本";
  if (code === "deployment_source_conflict") return "发布来源冲突，请核对发布记录";
  const [source, kind] = code.split("_");
  return source.toUpperCase() + " " +
    (kind === "missing" ? "缺失" : kind === "partial" ? "不完整" : "已过期");
}

const exclusions = new Map([
  ["no_proof_policy", "信号缺少对应的证明策略"],
  ["conflicting_candidates", "候选之间存在冲突"],
  ["no_supporting_evidence", "没有支持证据"],
  ["minimum_proof_obligation_missing", "缺少必要证明项"],
  ["minimum_proof_obligation_contradicted", "必要证明项存在反证"],
]);

const checks = { satisfied: "满足", missing: "缺失", contradicted: "存在反证" };

function download(report: Report) {
  const file = new Blob([JSON.stringify(report, null, 2)], {
    type: "application/json",
  });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(file);
  link.download = `relythra-${report.investigation_id}-report.json`;
  link.click();
  window.setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

const scopes = {
  unknown: "未知",
  single_container: "单个容器出现异常",
  multi_instance: "多个实例同时出现异常",
  service_wide: "服务整体延迟升高（不能据此推断每个实例都异常）",
};

const changes = {
  unknown: "未知",
  sql_change_associated: "已部署的 SQL 变更与慢查询指纹匹配",
  configuration_change_associated: "已部署的配置变更与报错的配置键匹配",
};

function conclusion(report: Report) {
  if (report.evidence_truncated)
    return `证据超过 ${report.evidence_limit} 条上限，当时未执行分析。`;
  if (!report.evidence_total) return "调查完成时没有可用证据。";
  if (!report.eligible_total) return "没有信号满足最低证明要求，原因仍待核实。";
  return "候选按置信等级排列，仍需结合支持证据和反证核实。";
}

function ModelDecision({ review }: { review: Report["model_review"] }) {
  if (!review) return null;
  if (review.status === "abstained")
    return <p>模型未提出候选，保留规则排序。</p>;
  if (review.status === "accepted")
    return <p>模型仅参与同等级排序。{review.reasons.includes("confidence_capped") && "置信建议已按证明等级下调。"}</p>;

  const reason = new Map([
    ["timeout", "模型请求超时"],
    ["rate_limited", "模型限流"],
    ["invalid_reference", "证据引用未通过核验"],
    ["invalid_output", "模型输出不符合约定"],
    ["interrupted", "推理过程已中断"],
    ["time_budget", "剩余时间不足"],
    ["input_budget", "模型输入超限"],
    ["output_budget", "模型输出超限"],
  ]).get(review.reasons[0]) ?? "模型建议不可用";
  return (
    <p className="notice" role="status">
      {reason}。调查以证据不足结束，以下仅展示规则结果。
    </p>
  );
}

function ReportBody({
  report,
  onSelect,
}: {
  report: Report;
  onSelect: Props["onSelect"];
}) {
  const versions = new Map(
    report.input_evidence.map((item) => [item.evidence_id, item]),
  );
  const alerts = report.timeline
    .filter((item) => item.source_type === "GRAFANA" && item.completeness === "COMPLETE")
    .map((item) => item.evidence_id);
  const refs = new Map(
    report.timeline.map((item, index) => [
      item.evidence_id,
      `E${String(index + 1).padStart(2, "0")}`,
    ]),
  );
  function links(ids: string[], label: string) {
    return ids.map((id) => (
      <button
        key={id}
        className="report-ref mono"
        title={id}
        aria-label={`${refs.get(id)} 报告${label} ${id}`}
        onClick={(event) => onSelect(id, event.currentTarget)}
      >
        {refs.get(id)}
      </button>
    ));
  }
  return (
    <>
      <div className="section-heading">
        <h2 id="report-heading">调查完成时的诊断</h2>
        <button onClick={() => download(report)}>导出 JSON</button>
      </div>
      <div className="diagnosis-summary">
        <span className={report.eligible_total ? "badge" : "badge warning"}>
          {report.eligible_total
            ? `展示 ${report.candidates.length} / ${report.eligible_total} 个候选`
            : "证据不足 · INCONCLUSIVE"}
        </span>
        <span className="muted">
          {report.signal_total} 条信号 · {report.evidence_total} 条证据
        </span>
      </div>
      <ModelDecision review={report.model_review} />
      <p>{conclusion(report)}</p>
      <DeploymentCoverage coverage={report.deployment_coverage} />
      {alerts.length > 0 && (
        <p>告警症状 {links(alerts, "告警症状")}</p>
      )}
      <div className="report-layout">
        <div>
          {report.candidates.map((item, index) => (
            <article className="candidate" key={index}>
              <div className="section-heading">
                <h3>
                  <span className="report-rank">{index + 1}</span>
                  {faults.get(item.fault_type) ?? item.fault_type}
                </h3>
                <span className="badge warning">
                  {item.confidence} · 定性等级
                </span>
              </div>
              <p className="muted mono">
                候选实体 · {item.entity_type} · {item.entity_id}{" "}
                {item.hypothesis && links(item.hypothesis.entity_evidence_ids, "候选实体")}
              </p>
              {item.mechanism && (
                <p>可能机制 · {mechanisms.get(item.mechanism) ?? item.mechanism}{" "}
                  {item.hypothesis && links(item.hypothesis.mechanism_evidence_ids, "可能机制")}
                </p>
              )}
              {item.hypothesis ? (
                <>
                  <p>影响范围 · {scopes[item.hypothesis.affected_scope]}{" "}
                    {links(item.hypothesis.scope_evidence_ids, "影响范围")}
                  </p>
                  <p>触发变更 · {changes[item.hypothesis.trigger_change]}{" "}
                    {links(item.hypothesis.change_evidence_ids, "关联变更")}
                  </p>
                  {item.hypothesis.deployment_id && (
                    <p className="muted">关联部署 {item.hypothesis.deployment_id}。关联不能证明因果关系。</p>
                  )}
                </>
              ) : (
                <p>{item.trigger_change ? "触发变更 · " + item.trigger_change : "触发变更尚未证实"}</p>
              )}
              <div className="report-citations">
                <span>支持证据</span>
                {links(item.proof.support_evidence_ids, "支持证据")}
                <span>反证</span>
                {item.proof.contradict_evidence_ids.length
                  ? links(item.proof.contradict_evidence_ids, "反证")
                  : "未记录"}
              </div>
              <p className="report-review">
                <strong>复查建议</strong>{" "}
                {reviews.get(item.review) ?? item.review}
              </p>
              <details>
                <summary>
                  证明项 {item.proof.assessments.length} · 独立来源{" "}
                  {item.proof.independent_source_group_count}
                </summary>
                <p lang="en">{item.proof.explanation}</p>
                <p className="mono muted">
                  {item.rule_id} ·{" "}
                  {item.proof.independent_source_groups.join(" / ")}
                </p>
                {item.proof.assessments.map((check) => (
                  <div className="report-check" key={check.obligation_id}>
                    <span
                      className={
                        check.status === "satisfied" ? "badge" : "badge warning"
                      }
                    >
                      {checks[check.status]}
                    </span>
                    <span className="mono">{check.obligation_id}</span>
                    {links(check.evidence_ids, check.obligation_id)}
                  </div>
                ))}
                {!!item.proof.reasons.length && (
                  <p>评级依据 · {item.proof.reasons.join("、")}</p>
                )}
                {!!item.missing_requirements.length && (
                  <p>候选缺口 · {item.missing_requirements.join("、")}</p>
                )}
              </details>
            </article>
          ))}
          {!!report.recovery_gaps?.length && (
            <p className="notice">采集缺口 · {report.recovery_gaps.map(gapLabel).join("、")}</p>
          )}
          {(report.missing_requirements.length > 0 ||
            report.excluded_reasons.length > 0) && (
            <div className="report-gaps">
              {!!report.missing_requirements.length && (
                <p>诊断缺口 · {report.missing_requirements.join("、")}</p>
              )}
              {!!report.excluded_reasons.length && (
                <p>
                  排除原因 ·{" "}
                  {report.excluded_reasons
                    .map((code) => exclusions.get(code) ?? code)
                    .join("、")}
                </p>
              )}
            </div>
          )}
        </div>
        {report.timeline.length > 0 && (
          <section className="report-history" aria-label="报告证据">
            <div className="section-heading">
              <h3>报告证据</h3>
              <span className="muted">UTC</span>
            </div>
            <ol>
              {report.timeline.map((item) => {
                const input = versions.get(item.evidence_id);
                return (
                  <li key={item.evidence_id}>
                    <button
                      onClick={(event) => onSelect(item.evidence_id, event.currentTarget)}
                      title={item.evidence_id}
                    >
                      <span className="report-ref mono">
                        {refs.get(item.evidence_id)}
                      </span>
                      <span>{item.source_type}</span>
                      <span
                        className={
                          item.completeness === "COMPLETE"
                            ? "badge"
                            : "badge warning"
                        }
                      >
                        {item.completeness}
                      </span>
                      {input?.runtime_mapping_version !== undefined && (
                        <span className="badge">映射 v{input.runtime_mapping_version}</span>
                      )}
                      {input?.source_mapping_version !== undefined && (
                        <span className="badge">
                          {input.source_mapping_type} v{input.source_mapping_version}
                        </span>
                      )}
                      <span className="mono muted">
                        {item.observed_start} – {item.observed_end}
                      </span>
                    </button>
                  </li>
                );
              })}
            </ol>
          </section>
        )}
      </div>
      {report.report_id && (
        <p className="report-versions mono">报告 ID {report.report_id}</p>
      )}
      <p className="report-versions mono">
        报告 {report.report_version} · 规则 {report.rule_set_version} · 阈值{" "}
        {report.threshold_version} · 证明策略 {report.proof_policy_version}
      </p>
      <p className="muted">
        报告按调查完成时的输入复算。下方时间线显示当前证据，可能包含后来补采的记录。
      </p>
    </>
  );
}

export default function DiagnosisReport({ id, onSelect }: Props) {
  const { resource, retry } = useReadResource(
    `/api/v1/investigations/${id}/diagnosis/report`,
    parseDiagnosisReport,
    id,
  );
  if (resource.state === "loading")
    return <p role="status">正在复算历史规则报告…</p>;
  if (resource.state === "error") {
    const [title, message] =
      resource.status === 404
        ? ["尚无历史报告", "调查可能尚未完成，或没有留存当时的诊断输入。"]
        : resource.status === 409
          ? [
              "历史版本不兼容",
              "当前规则、阈值或证明策略与历史版本不同，无法复算。",
            ]
          : ["历史报告加载失败", "请稍后重试，或切换到实时诊断。"];
    return (
      <div className="failure report-error" role="alert">
        <strong>{title}</strong>
        <p>{message}</p>
        <button onClick={retry}>重试报告</button>
      </div>
    );
  }
  return (
    <section
      className="diagnosis-section report"
      aria-labelledby="report-heading"
    >
      <ReportBody report={resource.data} onSelect={onSelect} />
    </section>
  );
}
