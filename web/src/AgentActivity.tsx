import { useState } from "react";
import { AdminAction } from "./AdminAction";
import { secureAdminOrigin } from "./mappingInspection";
import { investigationStatusLabels, isID, parseActivity } from "./investigation";
import { useReadResource } from "./useReadResource";

const tools = {
  query_metric_template: "指标查询",
  query_log_template: "日志查询",
  get_code_diff: "代码变更",
  get_workload_state: "运行时观测",
};

const failures = new Map([
  ["unavailable", "数据源暂不可用"],
  ["response_too_large", "响应超过大小限制"],
  ["missing_revision", "缺少可核验的代码版本"],
  ["missing_context", "调查上下文不完整"],
  ["mapping_conflict", "映射或模板不一致"],
  ["investigation_read_failed", "无法读取调查"],
  ["deployment_candidate_read_failed", "无法读取部署候选"],
  ["gap_persist_failed", "未能保存采集缺口"],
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

const guidance = {
  transient: "暂时故障 · 查看任务领取次数，等待自动重试结束后再核对结果。",
  permanent: "永久错误 · 核对工具输入和响应格式，修正后再调查。",
  limit: "资源超限 · 检查时间窗、返回量和调查预算。",
  permission: "权限受限 · 核对只读授权和凭据配置。",
  missing: "数据缺失 · 核对告警、服务映射和发布记录。",
  configuration: "配置冲突 · 核对项目、服务、环境和模板版本。",
  cancelled: "已取消 · 已保存的证据可在时间线查看。",
};

type Activity = ReturnType<typeof parseActivity>;

function InvestigationAction({ data }: { data: Activity }) {
  const [open, setOpen] = useState(false);
  const { control, version, investigation_id: id } = data;
  if (!control) return null;
  const cancel = control === "cancel";
  const label = cancel ? "取消调查" : "重新调查";
  if (!secureAdminOrigin(window.location))
    return <p>请通过本机或 HTTPS 工作台操作调查。</p>;
  return (
    <div>
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "收起调查操作" : label}
      </button>
      {open && (
        <AdminAction
          scope="investigation"
          path={`/api/v1/investigations/${id}/control`}
          credentialLabel="调查管理令牌"
          submitLabel={"确认" + label}
          payload={() => ({ action: control, version })}
          receipt={(row) => {
            const target = row.investigation_id;
            if (row.action !== control || typeof target !== "string" ||
                !isID(target) || (target.toLowerCase() === id) !== cancel)
              throw new Error();
            if (cancel) return "已取消调查，已保存的证据仍可查看。请刷新调查。";
            return (
              <>新调查已排队。 <a href={"/investigations/" + target}>打开新调查</a></>
            );
          }}
        >
          <p>
            {data.status === "COMPLETED" && "本次调查已完成，但最终报告未得出结论。"}
            {cancel
              ? "将停止后续采集，保留已保存的证据。已发出的请求无法撤回。"
              : "将按当前映射新建调查，保留原记录。已启用的报告通知仍会发送。"}
          </p>
        </AdminAction>
      )}
    </div>
  );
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
      {data.total !== undefined && (
        <p className="muted">
          完整证据 {data.complete} / {data.total} · 已保存的证据中标记为完整的条数
        </p>
      )}
      {data.failure && (
        <p className="notice">最近异常 · {failure(data.failure)}</p>
      )}
      {data.kind && <p>{guidance[data.kind]}</p>}
      <InvestigationAction key={id + ":" + data.version} data={data} />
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
            {call.kind && <p className="muted">{guidance[call.kind]}</p>}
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
