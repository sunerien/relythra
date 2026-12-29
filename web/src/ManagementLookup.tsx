import { useEffect, useRef, useState, type ReactNode } from "react";
import { object } from "./investigation";
import { canInspect, type MappingScope } from "./mappingInspection";

type Result<T> =
  | { state: "idle" | "loading" }
  | { state: "error"; message: string }
  | { state: "ready"; rows: T };

// Only mounted for an explicit inspection. The caller keys the component
// by scope so changes discard the result and abort pending requests.
export default function ManagementLookup<T>({
  scope, path, subject, parse, children,
}: {
  scope: MappingScope;
  path: string;
  subject: "映射" | "服务调用";
  parse: (value: unknown) => T;
  children: (rows: T) => ReactNode;
}) {
  const [result, setResult] = useState<Result<T>>({ state: "idle" });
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
      setResult({ state: "error", message: "读取" + subject + "超时，请重新查询。" });
    }, 15000);
    try {
      const response = await fetch(path, {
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
              : response.status === 422 && subject === "服务调用"
                ? "超出拓扑显示上限，请核对服务和调用数量。"
                : "读取" + subject + "失败，请检查服务状态后重新查询。";
        setResult({ state: "error", message });
        return;
      }
      const body: unknown = await response.json();
      if (controller.signal.aborted) return;
      try {
        setResult({ state: "ready", rows: parse(object(body).data) });
      } catch {
        setResult({ state: "error", message: "无法核对" + subject + "响应，请检查范围和接口版本。" });
      }
    } catch {
      if (!controller.signal.aborted)
        setResult({ state: "error", message: "无法读取" + subject + "，请检查网络后重新查询。" });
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
          {subject === "映射" ? "管理令牌" : "拓扑查询令牌"}
          <input
            type="password"
            ref={input}
            autoComplete="off"
            required
            disabled={result.state === "loading"}
          />
        </label>
        <button disabled={result.state === "loading"}>
          {subject === "映射" ? "查询当前映射" : "查询服务调用"}
        </button>
      </form>
      {result.state === "loading" && <p role="status">正在读取{subject === "映射" ? "数据源映射" : subject}…</p>}
      {result.state === "error" && (
        <p role="alert" className="notice">
          {result.message}
        </p>
      )}
      {result.state === "ready" && children(result.rows)}
    </div>
  );
}
