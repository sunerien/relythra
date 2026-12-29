import { useState } from "react";
import CatalogPicker from "./CatalogPicker";
import PendingAlerts from "./PendingAlerts";
import type { Selection } from "./directoryData";
import "./setup.css";
import MappingPanel from "./MappingPanel";
import { ReleaseRegistration } from "./AdminAction";
import { canInspect, secureAdminOrigin, type MappingScope } from "./mappingInspection";

export function ScopeActions({ scope, editable = false }: { scope: MappingScope; editable?: boolean }) {
  return (
    <>
      <MappingPanel scope={scope} editable={editable} />
      <ReleaseRegistration scope={scope} />
    </>
  );
}
function ScopePicker() {
  const [scope, setScope] = useState<MappingScope>();
  const [directory, setDirectory] = useState(() => secureAdminOrigin(window.location));
  const [selection, setSelection] = useState<Selection>();
  const [error, setError] = useState(false);
  return (
    <section className="scope-picker" aria-label="项目与服务配置">
      <div className="section-heading">
        <h2>项目与服务配置</h2>
        {scope ? (
          <button onClick={() => { setScope(undefined); setSelection(undefined); }}>切换范围</button>
        ) : secureAdminOrigin(window.location) && (
          <button onClick={() => { setDirectory(!directory); setError(false); }}>
            {directory ? "直接输入 UUID" : "选择或新建项目"}
          </button>
        )}
      </div>
      {scope ? (
        <>
          {selection && (
            <h3>{selection.project.name || selection.project.slug} / {selection.service.name || selection.service.slug} · {scope.environment}</h3>
          )}
          <details open={!selection}>
            <summary>查看项目与服务 ID</summary>
            <dl>
              <dt>项目 ID</dt>
              <dd className="mono">{scope.project_id}</dd>
              <dt>服务 ID</dt>
              <dd className="mono">{scope.service_id}</dd>
              <dt>环境</dt>
              <dd>{scope.environment}</dd>
            </dl>
          </details>
          <ScopeActions scope={scope} editable />
        </>
      ) : directory ? (
        <CatalogPicker select={(chosen, entries) => { setScope(chosen); setSelection(entries); }} />
      ) : (
        <>
          <p className="muted">
            可以从项目目录开始配置，也可以直接填写已登记的项目和服务 UUID。管理操作仅支持 HTTPS
            或本机回环地址。
          </p>
          <form
            className="config-grid"
            onSubmit={(event) => {
              event.preventDefault();
              const form = new FormData(event.currentTarget);
              const scope = {
                project_id: String(form.get("project")).trim().toLowerCase(),
                service_id: String(form.get("service")).trim().toLowerCase(),
                environment: String(form.get("environment")).trim(),
              };
              const valid = canInspect(scope, window.location);
              setError(!valid);
              if (valid) setScope(scope);
            }}
          >
            <label>
              项目 ID
              <input required name="project" placeholder="UUID" />
            </label>
            <label>
              服务 ID
              <input required name="service" placeholder="UUID" />
            </label>
            <label>
              环境标识
              <input required name="environment" placeholder="prod" />
            </label>
            <button className="primary">确认范围</button>
          </form>
          {error && (
            <p className="notice" role="alert">
              请核对项目、服务 UUID、环境标识与访问协议。
            </p>
          )}
        </>
      )}
    </section>
  );
}
export default function Configuration() {
  const [panel, setPanel] = useState<"setup" | "queue">();
  const setup = panel === "setup";
  const queue = panel === "queue";
  return (
    <div className="configuration">
      <div className="operator-actions">
        <button aria-expanded={queue} onClick={() => setPanel(queue ? undefined : "queue")}>
          {queue ? "关闭告警队列" : "待映射告警"}
        </button>
        <button aria-expanded={setup} onClick={() => setPanel(setup ? undefined : "setup")}>
          {setup ? "关闭配置" : "配置与发布"}
        </button>
      </div>
      {queue && <PendingAlerts />}
      {setup && <ScopePicker />}
    </div>
  );
}
