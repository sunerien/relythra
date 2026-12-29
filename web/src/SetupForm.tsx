import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { object } from "./investigation";
import { secureAdminOrigin } from "./mappingInspection";

type Props = {
  path: string;
  method: "GET" | "POST" | "PUT" | "DELETE";
  credential: string;
  submit: string;
  children?: ReactNode;
  payload?: (form: FormData) => Record<string, unknown>;
  onStart?: () => void;
  onRecheck?: (reason: "changed" | "unknown") => void;
  readError?: string;
  done: (data: unknown, sent?: Record<string, unknown>) => void;
};

// Configuration forms never persist credentials, forward them on redirect,
// retry writes automatically or show server-controlled error text.
export default function SetupForm({ path, method, credential, submit, children, payload, onStart, onRecheck, readError, done }: Props) {
  const password = useRef<HTMLInputElement>(null);
  const active = useRef<AbortController | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => () => {
    active.current?.abort();
    active.current = null;
  }, []);

  async function send(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!password.current || active.current || !secureAdminOrigin(window.location)) return;
    const token = password.current.value;
    password.current.value = "";
    if (!/^[!-~]{1,4096}$/.test(token))
      return setError("请仅输入管理令牌，不含空格或 Bearer 前缀。");
    let data;
    try {
      data = payload?.(new FormData(event.currentTarget));
    } catch {
      return setError("请核对标识、地址、标签与模板选择。地址仅支持无凭据的 HTTP 或 HTTPS 根地址。");
    }
    const controller = new AbortController();
    function uncertain() {
      if (onRecheck) onRecheck("unknown");
      else setError(method === "GET" ? readError ?? "无法核对目录，请重新查询。" : "无法确认保存结果，请重新查询后再操作。");
    }
    active.current = controller;
    setBusy(true);
    setError("");
    onStart?.();
    const timeout = window.setTimeout(() => {
      if (active.current !== controller) return;
      controller.abort();
      active.current = null;
      uncertain();
      setBusy(false);
    }, 15000);
    try {
      const response = await fetch(path, {
        method, mode: "same-origin", credentials: "omit", redirect: "error",
        referrerPolicy: "no-referrer", cache: "no-store", signal: controller.signal,
        headers: {
          Authorization: "Bearer " + token,
          ...(data ? { "Content-Type": "application/json" } : {}),
        },
        body: data ? JSON.stringify(data) : undefined,
      });
      if (controller.signal.aborted) return;
      if (response.status === 401) return setError("管理令牌未通过验证，请重新输入。");
      if (onRecheck && [400, 404, 409, 422].includes(response.status))
        return onRecheck("changed");
      if (response.status === 409)
        return setError("标识已被使用或配置版本已变化，请重新查询并核对。");
      if (response.status === 404)
        return setError("范围或配置不存在，请重新查询并核对接口版本。");
      if (response.status === 400 || response.status === 422)
        return setError("未通过校验，请核对标识、名称、标签及模板。");
      const expected = method === "POST" ? 201 : method === "DELETE" ? 204 : 200;
      if (response.status !== expected) return uncertain();
      const result: unknown = method === "DELETE" ? null : object(await response.json()).data;
      if (!controller.signal.aborted) done(result, data);
    } catch {
      if (!controller.signal.aborted) uncertain();
    } finally {
      window.clearTimeout(timeout);
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <form autoComplete="off" onSubmit={send} className="setup-form">
      <fieldset disabled={busy}>
        {children}
        <div className="setup-submit">
          <label>{credential}<input ref={password} required type="password" autoComplete="off" /></label>
          <button className="primary">{busy ? "正在提交…" : submit}</button>
        </div>
      </fieldset>
      {error && <p className="notice" role="alert">{error}</p>}
    </form>
  );
}
