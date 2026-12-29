import { useState } from "react";
import {
  catalogChange, directoryItem, directoryPage, type Entry, type Selection,
} from "./directoryData";
import { canInspect, type MappingScope } from "./mappingInspection";
import SetupForm from "./SetupForm";

type Page = ReturnType<typeof directoryPage>;

export function Directory({ project, choose, readOnly = false }: {
  project?: Pick<Entry, "id">;
  choose: (entry: Entry) => void;
  readOnly?: boolean;
}) {
  const [page, setPage] = useState<Page>();
  const [cursor, setCursor] = useState("");
  const [form, setForm] = useState<Entry | "new">();
  const type = project ? "服务" : "项目";
  const path = project ? "/api/v1/projects/" + project.id + "/services" : "/api/v1/projects";

  if (form && !readOnly) {
    const item = form === "new" ? undefined : form;
    return (
      <>
        <div className="section-heading">
          <h3>{item ? "修改名称 · " + item.slug : "新建" + type}</h3>
          <button onClick={() => setForm(undefined)}>取消</button>
        </div>
        <p className="muted">标识用于关联告警和证据，创建后固定。请使用公开名称，避免填写敏感信息。</p>
        <SetupForm
          path={item ? path + "/" + item.id : path}
          method={item ? "PUT" : "POST"}
          credential={type + "保存令牌"}
          submit={item ? "保存" + type + "名称" : "创建" + type}
          payload={(data) => catalogChange(data, item)}
          done={(raw, sent) => {
            const row = directoryItem(raw, project?.id);
            if (row.name !== sent?.name || (item
              ? row.id !== item.id || row.slug !== item.slug || row.updated_at === item.updated_at
              : row.slug !== sent.slug)) throw new Error();
            choose(row);
          }}
        >
          <div className="config-grid">
            {!item && <label>{type}标识
              <input name="slug" required maxLength={63} pattern="[a-z0-9][a-z0-9\-]{0,62}"
                placeholder={project ? "orders" : "shop"} />
            </label>}
            <label>{type}名称<input name="name" required maxLength={80} defaultValue={item?.name} /></label>
          </div>
        </SetupForm>
      </>
    );
  }
  return (
    <>
      <div className="section-heading">
        <h3>选择{type}</h3>
        {!readOnly && <button onClick={() => setForm("new")}>新建{type}</button>}
      </div>
      <SetupForm
        key={cursor}
        path={path + (cursor ? "?after=" + cursor : "")} method="GET"
        credential={type + "查询令牌"} submit={"查询" + type}
        onStart={() => setPage(undefined)}
        done={(raw) => setPage(directoryPage(raw, cursor, project?.id))}
      />
      {page && (
        <>
          {!page.rows.length && <p role="status">暂无已登记的{type}。</p>}
          <ul className="catalog-results">
            {page.rows.map((entry) => (
              <li key={entry.id}>
                <button onClick={() => choose(entry)} aria-label={"选择" + type + " " + entry.slug}>
                  <strong>{entry.slug}</strong> {entry.name}
                </button>
                {!readOnly && (
                  <button onClick={() => setForm(entry)} aria-label={"修改" + type + " " + entry.slug + " 名称"}>改名</button>
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      {page?.next && <button onClick={() => { setPage(undefined); setCursor(page.next); }}>切换到下一页</button>}
      {cursor && <button onClick={() => { setPage(undefined); setCursor(""); }}>返回首批{type}</button>}
      {cursor && !page && <p className="muted">请重新授权查询下一页。</p>}
    </>
  );
}

export default function CatalogPicker({ select }: {
  select: (scope: MappingScope, entries: Selection) => void;
}) {
  const [project, setProject] = useState<Entry>();
  const [service, setService] = useState<Entry>();
  return (
    <div className="catalog-picker">
      <p className="muted">每次查询或保存都要重新输入管理令牌。仅操作当前系统的登记信息，所有请求均记录审计。</p>
      {project && (
        <div className="selected-scope">
          <span>项目 · <strong>{project.slug}</strong> {project.name}</span>
          <button onClick={() => { setService(undefined); setProject(undefined); }}>重选项目</button>
          {service && <>
            <span>服务 · <strong>{service.slug}</strong> {service.name}</span>
            <button onClick={() => setService(undefined)}>重选服务</button>
          </>}
        </div>
      )}
      {project && service ? (
        <form className="filters" onSubmit={(event) => {
          event.preventDefault();
          const scope = {
            project_id: project.id, service_id: service.id,
            environment: String(new FormData(event.currentTarget).get("environment")),
          };
          if (canInspect(scope, window.location)) select(scope, { project, service });
        }}>
          <label>环境标识<input name="environment" placeholder="prod" required maxLength={32} pattern="[a-z0-9][a-z0-9\-]{0,31}" /></label>
          <button className="primary">确认范围</button>
        </form>
      ) : (
        <Directory key={project?.id ?? "projects"} project={project} choose={project ? setService : setProject} />
      )}
    </div>
  );
}
