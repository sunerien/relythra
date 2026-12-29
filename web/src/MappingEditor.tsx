import { useState } from "react";
import { ConnectionTest } from "./AdminAction";
import { mappingSources, type MappingScope } from "./mappingInspection";
import {
  publicMapping, verifySaved, type EditableMapping, type Options,
} from "./mappingSetup";
import SetupForm from "./SetupForm";

const mappings = "/api/v1/data-source-mappings";
type Edit =
  | { kind: "create"; row?: undefined }
  | { kind: "edit" | "remove"; row: EditableMapping };

export default function MappingEditor({ scope, options, initial }: {
  scope: MappingScope;
  options: Options;
  initial: EditableMapping[];
}) {
  const [rows, setRows] = useState(initial);
  const [edit, setEdit] = useState<Edit>();
  const [newSource, setNewSource] = useState("");
  const [notice, setNotice] = useState("");
  const remaining = mappingSources.filter((kind) => !rows.some((row) => row.source === kind));
  const row = edit?.row;
  const source = row?.source ?? newSource;
  const path = row ? mappings + "/" + row.id : mappings;

  function start(change: Edit) {
    setNotice("");
    setNewSource(remaining.includes("PROMETHEUS") ? "PROMETHEUS" : remaining[0]);
    setEdit(change);
  }
  return (
    <section className="mapping-editor" aria-label="维护数据源映射">
      <div className="section-heading">
        <h3>{options.project} / {options.service} · {scope.environment}</h3>
        {edit ? <button onClick={() => setEdit(undefined)}>取消操作</button> :
          remaining.length > 0 && <button onClick={() => start({ kind: "create" })}>新增映射</button>}
      </div>
      {notice && <p className="action-result" role="status">{notice}</p>}
      {!edit ? (
        <>
          {!rows.length && <p>当前范围没有已登记的数据源映射。</p>}
          <ul className="mapping-results">
            {rows.map((item) => (
              <li key={item.id + "/" + item.version}>
                <strong>{item.source}</strong>
                <span>映射 v{item.version} · {item.templates} 个模板 · {item.configured ? "已登记凭据引用" : "未登记凭据引用"}</span>
                {item.labelCheck && <span>{item.mismatched && !item.unsupported ?
                  "请修正与当前范围不符或不完整的 Compose 标签。" : item.labelCheck}</span>}
                {!item.unsupported && <button onClick={() => start({ kind: "edit", row: item })}>修改 {item.source}</button>}
                <button onClick={() => start({ kind: "remove", row: item })}>删除 {item.source}</button>
                <ConnectionTest scope={scope} id={item.id} version={item.version} source={item.source} />
              </li>
            ))}
          </ul>
          <p className="muted">连接测试只读访问已登记的固定路径。保存配置不会自动发起测试。</p>
        </>
      ) : edit.kind === "remove" && row ? (
        <SetupForm
          path={path + "?expected_version=" + row.version}
          method="DELETE" credential="映射删除令牌" submit="确认删除"
          done={() => {
            setRows(rows.filter((item) => item.id !== row.id));
            setEdit(undefined);
            setNotice(source + " 映射已停用。历史证据保留。");
          }}
        >
          <p className="notice">删除 {source} 映射 v{row.version} 将停止此来源的后续采集。已采集的证据会保留。</p>
          <label><input type="checkbox" required /> 确认停用此映射</label>
        </SetupForm>
      ) : (
        <>
          {row ? <h4>修改 {source} · v{row.version}</h4> : (
            <label className="source-choice">数据源类型
              <select value={source} onChange={(e) => setNewSource(e.target.value)}>
                {remaining.map((name) => <option key={name}>{name}</option>)}
              </select>
            </label>
          )}
          <SetupForm
            key={source} path={path} method={row ? "PUT" : "POST"}
            credential="映射保存令牌" submit={row ? "保存映射" : "创建映射"}
            payload={(form) => publicMapping(form, source, scope, options, row)}
            done={(data, sent) => {
              const saved = verifySaved(data, scope, options, sent, row);
              if (!row && rows.some((item) => item.id === saved.id)) throw new Error();
              setRows(row ? rows.map((item) => item.id === row.id ? saved : item) : [...rows, saved]);
              setEdit(undefined);
              setNotice(source + " 映射已保存。可单独测试当前版本。");
            }}
          >
            <p className="muted">{row?.configured ?
              "保留现有凭据引用，关联的根地址和仓库不可改绑。" :
              "只填写公开配置。根地址须在服务端允许名单内，不要输入凭据或令牌。"}</p>
            <div className="config-grid">
              <label>数据源根地址
                <input required type="url" name="endpoint" readOnly={row?.configured} defaultValue={row?.endpoint}
                  placeholder="https://metrics.example.org" maxLength={512} />
              </label>
              {source === "GITHUB" && <label>GitHub 仓库
                <input required name="repository" readOnly={row?.configured} defaultValue={row?.repository}
                  placeholder="owner/name" maxLength={201} />
              </label>}
            </div>
            {source === "RUNTIME" && (
              <>
                <h4>Docker Compose 标签</h4>
                <p className="muted">project = {options.project} · service = {options.service} · env = {scope.environment}</p>
                <div className="config-grid">
                  <label>host_id<input name="host_id" required maxLength={128} defaultValue={row?.host} /></label>
                  <label>container_id<input name="container_id" required maxLength={128} defaultValue={row?.container} /></label>
                </div>
                <p className="muted">三个运行时模板一并启用。采集还需要 Prometheus 与 Loki 映射。已有 cgroup 绑定保持不变。</p>
              </>
            )}
            <fieldset className="template-list">
              <legend>{source === "RUNTIME" ? "必需模板" : "查询模板 · 至少选择一个"}</legend>
              {options.templates[source].map((id) => (
                <label key={id}>
                  <input type="checkbox" name="template" value={id} disabled={source === "RUNTIME"}
                    defaultChecked={source === "RUNTIME" || row?.templateIDs.includes(id)} />
                  {id}
                </label>
              ))}
            </fieldset>
          </SetupForm>
        </>
      )}
    </section>
  );
}
