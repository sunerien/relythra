import { useState } from "react";
import {
  initialList,
  investigationStatuses,
  investigationStatusLabels,
  type parseInvestigationPage,
  severities,
} from "./investigation";
import { useInvestigationList } from "./useReadResource";

type Query = typeof initialList;

function duration(ms: number | null) {
  if (ms === null) return "未知";
  if (ms < 1000) return ms + " ms";
  const seconds = Math.floor(ms / 1000);
  if (seconds < 60) return seconds + " 秒";
  return Math.floor(seconds / 60) + " 分 " + (seconds % 60) + " 秒";
}

function ListTime({ value }: { value: string }) {
  return (
    <time dateTime={value}>
      {new Date(value).toISOString().slice(0, 19).replace("T", " ")}
    </time>
  );
}

type ListRow = ReturnType<typeof parseInvestigationPage>["items"][number];
const deploymentLabels = {
  tied: "同一时间有多次部署",
  missing: "无部署候选",
  unconfirmed: "暂无已确认部署",
  incomplete: "候选范围不完整",
};

function Version({ value }: { value?: string }) {
  if (!value || value.length <= 28) return <strong>{value ?? "版本未知"}</strong>;
  return (
    <details>
      <summary title="完整部署版本">
        {value.slice(0, 12)}…{value.slice(-8)}
      </summary>
      <span className="mono">{value}</span>
    </details>
  );
}

function DeploymentSummary({ row }: { row: ListRow }) {
  const latest = row.latest_deployment;
  const count = row.deployment_candidate_count;
  if (!latest) return count ? count + " 个候选" : deploymentLabels.missing;
  return (
    <div className="list-deployment">
      {latest.state === "confirmed" ? (
        <Version value={latest.version} />
      ) : (
        <span>{deploymentLabels[latest.state]}</span>
      )}
      {latest.finished_at && <ListTime value={latest.finished_at} />}
      {count > 0 && (
        <span className="muted">
          {count} 个候选{count > 1 && " · 归因待核对"}
        </span>
      )}
    </div>
  );
}

export default function InvestigationList({
  query,
  onQuery,
  onOpen,
}: {
  query: Query;
  onQuery: (next: Query) => void;
  onOpen: (id: string) => void;
}) {
  const { status, severity, service, cursors } = query;
  const [draft, setDraft] = useState({ status, severity, service });
  const params = new URLSearchParams({ limit: "20" });
  if (status) params.set("status", status);
  if (severity) params.set("severity", severity);
  if (service) params.set("service", service);
  const before = cursors.at(-1);
  if (before) params.set("before", before);
  const { resource, retry } = useInvestigationList(
    "/api/v1/investigations?" + params,
  );
  const page = resource.state === "ready" ? resource.data : undefined;
  const next = page?.next;

  return (
    <section className="investigation-list" aria-labelledby="list-title">
      <div className="section-heading">
        <h2 id="list-title">调查列表</h2>
        <button onClick={retry} disabled={resource.state === "loading"}>
          刷新列表
        </button>
      </div>
      <form
        className="filters"
        onSubmit={(event) => {
          event.preventDefault();
          onQuery({ ...draft, cursors: [] });
        }}
      >
        <label>
          调查状态
          <select
            name="status"
            value={draft.status}
            onChange={(event) =>
              setDraft({ ...draft, status: event.target.value })
            }
          >
            <option value="">全部状态</option>
            {investigationStatuses.map((value) => (
              <option key={value} value={value}>
                {investigationStatusLabels[value]}
              </option>
            ))}
          </select>
        </label>
        <label>
          严重度
          <select
            name="severity"
            value={draft.severity}
            onChange={(event) =>
              setDraft({ ...draft, severity: event.target.value })
            }
          >
            <option value="">全部级别</option>
            {severities.map((value) => (
              <option key={value}>{value}</option>
            ))}
          </select>
        </label>
        <label>
          服务标识
          <input
            name="service"
            value={draft.service}
            onChange={(event) =>
              setDraft({ ...draft, service: event.target.value })
            }
            placeholder="如 checkout-api"
            maxLength={63}
            pattern="[a-z0-9]([a-z0-9]|-){0,62}"
            title="小写字母、数字或连字符，不能以连字符开头"
          />
        </label>
        <button className="primary" type="submit">
          筛选
        </button>
        <button
          type="button"
          onClick={() => {
            setDraft(initialList);
            onQuery(initialList);
          }}
        >
          重置
        </button>
      </form>
      {resource.state === "loading" && <p role="status">正在加载调查…</p>}
      {resource.state === "error" && (
        <div className="failure" role="alert">
          <p>调查列表加载失败，请重试。仍可输入 ID 打开调查。</p>
          <button onClick={retry}>重试列表</button>
        </div>
      )}
      {page &&
        (page.items.length === 0 ? (
          <p role="status" className="empty-state">
            {before
              ? "本页暂无调查"
              : status || severity || service
                ? "没有符合筛选条件的调查"
                : "暂无调查"}
          </p>
        ) : (
          <>
            <p className="muted">
              按开始时间倒序排列 · 进行中的耗时截至本次刷新 · 部署按完成时间显示，关联不代表故障原因
            </p>
            <table aria-label="调查列表">
              <thead>
                <tr>
                  {[
                    "服务 / 项目",
                    "调查状态",
                    "严重度",
                    "开始时间 (UTC)",
                    "耗时",
                    "最近确认部署 (UTC)",
                    "正式报告置信度",
                    "操作",
                  ].map((title) => (
                    <th key={title} scope="col">
                      {title}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {page.items.map((row) => (
                  <tr key={row.investigation_id}>
                    <th scope="row">
                      <strong>{row.service_slug ?? "服务映射待核对"}</strong>
                      <span className="muted">
                        {row.project_slug} / {row.environment ?? "环境未知"}
                      </span>
                      <span className="mono">
                        {row.investigation_id.slice(0, 8)}
                      </span>
                    </th>
                    <td data-label="调查状态">
                      <span className="badge" data-level={row.status}>
                        {investigationStatusLabels[row.status]}
                      </span>
                    </td>
                    <td data-label="严重度">
                      <span data-level={row.severity}>{row.severity}</span>
                    </td>
                    <td data-label="开始时间 (UTC)">
                      <ListTime value={row.started_at} />
                    </td>
                    <td className="duration-cell" data-label="耗时">{duration(row.duration_ms)}</td>
                    <td className="deployment-cell" data-label="最近确认部署 (UTC)">
                      <DeploymentSummary row={row} />
                    </td>
                    <td className="confidence-cell" data-label="正式报告置信度">
                      {row.report_confidence ?? "暂无报告"}
                    </td>
                    <td>
                      <button
                        aria-label={"查看调查 " + row.investigation_id}
                        onClick={() => onOpen(row.investigation_id)}
                      >
                        查看详情
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </>
        ))}
      {(before || next) && (
        <div className="pagination">
          <button
            disabled={!before}
            onClick={() => onQuery({ ...query, cursors: cursors.slice(0, -1) })}
          >
            上一页
          </button>
          <span role="status">第 {cursors.length + 1} 页</span>
          <button
            disabled={!next}
            onClick={() =>
              next && onQuery({ ...query, cursors: [...cursors, next] })
            }
          >
            下一页
          </button>
        </div>
      )}
    </section>
  );
}
