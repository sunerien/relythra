import { useState } from "react";
import MappingPanel from "./MappingPanel";
import { ReleaseRegistration } from "./AdminAction";
import { canInspect, type MappingScope } from "./mappingInspection";

export function ScopeActions({ scope }: { scope: MappingScope }) {
  return (
    <>
      <MappingPanel scope={scope} />
      <ReleaseRegistration scope={scope} />
    </>
  );
}
function ScopePicker() {
  const [scope, setScope] = useState<MappingScope>();
  const [error, setError] = useState(false);
  return (
    <section className="scope-picker" aria-label="项目与服务配置">
      <div className="section-heading">
        <h2>项目与服务配置</h2>
        {scope && <button onClick={() => setScope(undefined)}>切换范围</button>}
      </div>
      {scope ? (
        <>
          <dl>
            <dt>项目 ID</dt>
            <dd className="mono">{scope.project_id}</dd>
            <dt>服务 ID</dt>
            <dd className="mono">{scope.service_id}</dd>
            <dt>环境</dt>
            <dd>{scope.environment}</dd>
          </dl>
          <ScopeActions scope={scope} />
        </>
      ) : (
        <>
          <p className="muted">
            填写已登记的项目和服务
            UUID，或在调查摘要中直接核对当前范围。管理操作仅支持 HTTPS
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
  const [open, setOpen] = useState(false);
  return (
    <div className="configuration">
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "关闭配置" : "配置与发布"}
      </button>
      {open && <ScopePicker />}
    </div>
  );
}
