import { useState } from "react";
import { Directory } from "./CatalogPicker";
import type { Entry } from "./directoryData";
import { secureAdminOrigin } from "./mappingInspection";
import { confirmedInvestigation, pendingPage, type Pending } from "./pendingAlert";
import SetupForm from "./SetupForm";

function AlertDetails({ row }: { row: Pending }) {
  return (
    <div className="queue-details">
      <div>
        <span className="badge">{row.severity}</span>
        <strong>{row.name || "未提供可展示的名称"}</strong>
      </div>
      <span>项目 <b>{row.project}</b> · <time dateTime={row.start}>{row.start.slice(0, 19).replace("T", " ")} UTC</time></span>
      <span className="muted">上报服务 {row.service || "—"} · 上报环境 {row.environment || "—"}</span>
      <span className="mono muted">告警 {row.id} · v{row.version}</span>
    </div>
  );
}

type Outcome = { investigation: string } | { error: "changed" | "unknown" };

function Review({ row, back, finish }: {
  row: Pending;
  back: () => void;
  finish: (result: Outcome) => void;
}) {
  const [target, setTarget] = useState<Entry>();
  const [verified, setVerified] = useState(false);
  return (
    <>
      <div className="section-heading">
        <h2>核对告警归属</h2>
        <button onClick={back}>返回告警队列</button>
      </div>
      <AlertDetails row={row} />
      <p className="muted">上报标签仅供参考，请按实际归属选择项目内的服务。</p>
      <details><summary>查看事件 ID</summary><span className="mono">{row.incident}</span></details>
      {!target ? (
        <Directory project={{ id: row.projectID }} choose={setTarget} readOnly />
      ) : (
        <>
          <div className="selected-scope">
            <span>目标服务 · <strong>{row.project} / {target.slug}</strong> {target.name}</span>
            <button onClick={() => { setTarget(undefined); setVerified(false); }}>重选服务</button>
          </div>
          <SetupForm
            path={"/api/v1/alerts/" + row.id + "/confirm-mapping"}
            method="POST" credential="映射确认令牌" submit="确认并创建调查"
            payload={(form) => ({
              incident_id: row.incident, expected_version: row.version, service_id: target.id,
              environment: String(form.get("environment")),
            })}
            onRecheck={(error) => finish({ error })}
            done={(raw, sent) => finish({ investigation: confirmedInvestigation(raw, row, target, sent?.environment) })}
          >
            <div className="config-grid queue-target">
              <label>目标环境
                <input required name="environment" placeholder="例如 prod" maxLength={32}
                  pattern="[a-z0-9][a-z0-9\-]{0,31}" onChange={() => setVerified(false)} />
              </label>
            </div>
            <p className="muted">确认后将创建调查并排队采集证据。若提交中断，请先核对队列和调查列表。</p>
            <label className="queue-confirm">
              <input type="checkbox" required checked={verified} onChange={(event) => setVerified(event.target.checked)} />
              已核对服务和环境
            </label>
          </SetupForm>
        </>
      )}
    </>
  );
}

export default function PendingAlerts() {
  const [page, setPage] = useState<ReturnType<typeof pendingPage>>();
  const [cursor, setCursor] = useState("");
  const [selected, setSelected] = useState<Pending>();
  const [outcome, setOutcome] = useState<Outcome>();
  function reset(after: string) {
    setPage(undefined);
    setSelected(undefined);
    setOutcome(undefined);
    setCursor(after);
  }
  if (!secureAdminOrigin(window.location))
    return <p className="notice">告警队列仅支持 HTTPS 或本机回环地址。</p>;
  return (
    <section className="scope-picker" aria-label="告警映射队列">
      {selected ? (
        <Review row={selected} back={() => setSelected(undefined)}
          finish={(result) => { reset(""); setOutcome(result); }} />
      ) : (
        <>
          <h2>待映射告警</h2>
          <p className="muted">仅列出仍在触发、尚未关联服务和调查的 Grafana 告警。每次查询和确认都需要管理令牌。</p>
          {outcome && ("investigation" in outcome ? (
            <p className="action-result queue-success" role="status">映射已确认，采集已排队。{" "}
              <a href={"/investigations/" + outcome.investigation}>打开新调查</a>
            </p>
          ) : (
            <p className="notice" role="alert">{outcome.error === "changed"
              ? "告警可能已恢复、已处理或服务范围有变，请重新查询。"
              : "无法确认提交结果，请先核对告警队列和调查列表。"}</p>
          ))}
          {cursor && !page && <p role="status">已切换到下一批，请重新授权查询。</p>}
          <SetupForm
            key={cursor} path={"/api/v1/alerts/pending" + (cursor ? "?after=" + cursor : "")}
            method="GET" credential="告警查询令牌" submit="查询待映射告警"
            readError="无法核对告警队列，请重新查询。"
            onStart={() => reset(cursor)}
            done={(data) => setPage(pendingPage(data, cursor))}
          />
          {page && (page.rows.length ? (
            <ul className="queue-results">
              {page.rows.map((row) => (
                <li key={row.id}>
                  <AlertDetails row={row} />
                  <button aria-label={"核对告警 " + row.id} onClick={() => setSelected(row)}>核对归属</button>
                </li>
              ))}
            </ul>
          ) : <p role="status">本页暂无待映射告警。</p>)}
          <div className="operator-actions">
            {page?.next && <button onClick={() => reset(page.next)}>下一批告警</button>}
            {cursor && <button onClick={() => reset("")}>返回首批告警</button>}
          </div>
        </>
      )}
    </section>
  );
}
