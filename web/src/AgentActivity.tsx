import { useState } from "react";
import { investigationStatusLabels, parseActivity } from "./investigation";
import { useReadResource } from "./useReadResource";

const tools = {
  query_metric_template: "指标查询",
  query_log_template: "日志查询",
  get_code_diff: "代码变更",
  get_workload_state: "运行时观测",
};

const failures = new Map([
  ["timeout", "请求超时"],
  ["agent_budget_exhausted", "调查预算已耗尽"],
  ["agent_cancelled", "任务已取消"],
  ["lease_expired", "任务租约已过期"],
  ["rate_limited", "数据源限流"],
  ["permission_denied", "读取权限不足"],
  ["secret_unavailable", "凭据不可用"],
  ["invalid_response", "响应格式异常"],
  ["network_error", "数据源不可达"],
  ["request_rejected", "请求被拒绝"],
  ["audit_unavailable", "无法写入审计记录"],
  ["mapping_read_failed", "无法读取映射"],
  ["diagnosis_failed", "诊断分析失败"],
  ["evidence_persist_failed", "证据未能保存"],
]);

function failure(code: string) {
  return failures.get(code) ?? "原因未分类，请核对 Worker 审计记录";
}

type Props = {
  id: string;
  onSelect: (id: string, opener: HTMLButtonElement) => void;
};

function Calls({ id, onSelect }: Props) {
  const { resource, retry } = useReadResource(
    `/api/v1/investigations/${id}/agent-activity`,
    parseActivity,
    id,
  );
  if (resource.state === "loading")
    return <p role="status">正在读取工具调用…</p>;
  if (resource.state === "error")
    return (
      <div role="alert" className="failure">
        <p>执行记录不可用，仍可查看诊断和时间线。</p>
        <button onClick={retry}>重试执行记录</button>
      </div>
    );
  const { data } = resource;
  return (
    <>
      <p role="status">
        当前步骤 · {investigationStatusLabels[data.status]} · 任务领取{" "}
        {data.attempts} 次
      </p>
      {data.failure && (
        <p className="notice">最近异常 · {failure(data.failure)}</p>
      )}
      {!data.calls.length && <p>尚未记录工具调用。</p>}
      <ol className="activity-log">
        {data.calls.map((call) => (
          <li key={call.id} data-state={call.status}>
            <div className="section-heading">
              <strong>{tools[call.tool]}</strong>
              <span
                className={call.status === "FAILED" ? "badge warning" : "badge"}
              >
                {
                  { STARTED: "执行中", SUCCEEDED: "已完成", FAILED: "失败" }[
                    call.status
                  ]
                }
                {call.duration_ms !== null && " · " + call.duration_ms + " ms"}
              </span>
            </div>
            <time className="mono" dateTime={call.started_at}>
              {new Date(call.started_at).toISOString()}
            </time>
            {call.status === "FAILED" && <p>{failure(call.failure)}</p>}
            <div className="observation-links">
              {call.observations.map((item) => (
                <button
                  key={item.id}
                  title={item.id}
                  onClick={(event) => onSelect(item.id, event.currentTarget)}
                >
                  {item.source} · {item.completeness}
                </button>
              ))}
              {!call.observations.length && (
                <span className="muted">
                  {call.status === "STARTED" ? "等待观测" : "未关联证据"}
                </span>
              )}
            </div>
          </li>
        ))}
      </ol>
    </>
  );
}

export default function AgentActivity(props: Props) {
  const [open, setOpen] = useState(false);
  return (
    <section className="notifications" aria-labelledby="activity-heading">
      <div className="section-heading">
        <h2 id="activity-heading">Agent 执行记录</h2>
        <button aria-expanded={open} onClick={() => setOpen(!open)}>
          {open ? "收起工具调用" : "查看工具调用"}
        </button>
      </div>
      {open && <Calls {...props} />}
    </section>
  );
}
