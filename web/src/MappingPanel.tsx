import { useEffect, useRef, useState } from "react";
import { ConnectionTest } from "./AdminAction";
import { object } from "./investigation";
import {
  canInspect,
  mappingSources,
  parseMappings,
  type MappingScope,
} from "./mappingInspection";

type Result =
  | { state: "idle" | "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; rows: ReturnType<typeof parseMappings> };

function MappingLookup({ scope }: { scope: MappingScope }) {
  const [result, setResult] = useState<Result>({ state: "idle" });
  const input = useRef<HTMLInputElement>(null);
  const active = useRef<AbortController | null>(null);
  useEffect(
    () => () => {
      active.current?.abort();
      active.current = null;
    },
    [],
  );

  async function inspect() {
    if (!input.current || active.current || !canInspect(scope, window.location)) return;
    const token = input.current.value;
    input.current.value = "";
    if (!/^[!-~]{1,4096}$/.test(token)) {
      setResult({ state: "error", message: "请仅输入管理令牌，不含空格或 Bearer 前缀。" });
      return;
    }
    const controller = new AbortController();
    active.current = controller;
    setResult({ state: "loading" });
    const timeout = window.setTimeout(() => {
      if (active.current !== controller) return;
      controller.abort();
      active.current = null;
      setResult({ state: "error", message: "读取映射超时，请重新查询。" });
    }, 15000);
    try {
      // One more than the maximum so a full set still has an empty next_cursor.
      const query = new URLSearchParams({
        project_id: scope.project_id,
        service_id: scope.service_id,
        environment: scope.environment,
        limit: String(mappingSources.length + 1),
      });
      const response = await fetch("/api/v1/data-source-mappings?" + query, {
        method: "GET",
        mode: "same-origin",
        credentials: "omit",
        redirect: "error",
        cache: "no-store",
        referrerPolicy: "no-referrer",
        signal: controller.signal,
        headers: { Authorization: "Bearer " + token },
      });
      if (controller.signal.aborted) return;
      if (!response.ok) {
        const message =
          response.status === 401
            ? "管理令牌未通过验证，请重新输入。"
            : response.status === 503
              ? "管理接口暂不可用，请核对服务配置。"
              : "读取映射失败，请检查服务状态后重新查询。";
        setResult({ state: "error", message });
        return;
      }
      const body: unknown = await response.json();
      if (controller.signal.aborted) return;
      try {
        setResult({ state: "ready", rows: parseMappings(object(body).data, scope) });
      } catch {
        setResult({ state: "error", message: "无法核对映射响应，请检查范围和接口版本。" });
      }
    } catch {
      if (!controller.signal.aborted)
        setResult({ state: "error", message: "无法读取映射，请检查网络后重新查询。" });
    } finally {
      window.clearTimeout(timeout);
      if (active.current === controller) active.current = null;
    }
  }
  return (
    <div>
      <p className="muted">
        仅在可信设备上输入单管理员令牌。每次查询需重新输入，服务端会记录访问审计。
      </p>
      <form
        className="filters"
        autoComplete="off"
        onSubmit={(event) => {
          event.preventDefault();
          void inspect();
        }}
      >
        <label>
          管理令牌
          <input
            type="password"
            ref={input}
            autoComplete="off"
            required
            disabled={result.state === "loading"}
          />
        </label>
        <button disabled={result.state === "loading"}>查询当前映射</button>
      </form>
      {result.state === "loading" && <p role="status">正在读取数据源映射…</p>}
      {result.state === "error" && (
        <p role="alert" className="notice">
          {result.message}
        </p>
      )}
      {result.state === "ready" && (
        <div role="status">
          {result.rows.length ? (
            <>
              <ul className="mapping-results">
                {result.rows.map((row) => (
                  <li key={row.source}>
                    <strong className="mono">{row.source}</strong>
                    <span>
                      映射 v{row.version} · {row.templates} 个模板 ·{" "}
                      {row.configured ? "已登记凭据引用" : "未登记凭据引用"}
                    </span>
                    {row.labelCheck && <span>{row.labelCheck}</span>}
                    {row.id && (
                      <ConnectionTest
                        scope={scope}
                        id={row.id}
                        version={row.version}
                        source={row.source}
                      />
                    )}
                  </li>
                ))}
              </ul>
              {result.rows.length < mappingSources.length && (
                <p>
                  未登记 ·{" "}
                  {mappingSources
                    .filter((name) => !result.rows.some((row) => row.source === name))
                    .join("、")}
                </p>
              )}
            </>
          ) : (
            <p>当前范围没有已登记的数据源映射。</p>
          )}
          <p className="muted">
            历史采集配置可能不同。查询后可单独测试当前版本的连接。
          </p>
        </div>
      )}
    </div>
  );
}

export default function MappingPanel({ scope }: { scope: MappingScope }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mapping-inspection">
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "关闭映射核对" : "核对数据源映射"}
      </button>
      {open &&
        (canInspect(scope, window.location) ? (
          <MappingLookup scope={scope} />
        ) : (
          <p className="notice">请核对调查范围，并使用 HTTPS 或本机回环地址访问工作台。</p>
        ))}
    </div>
  );
}
