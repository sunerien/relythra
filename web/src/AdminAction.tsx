import {
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { isID, object } from "./investigation";
import { canInspect, secureAdminOrigin, type MappingScope } from "./mappingInspection";

type Action = {
  scope: MappingScope | "notification" | "investigation";
  path: string;
  credentialLabel: string;
  submitLabel: string;
  children?: ReactNode;
  payload?: (form: FormData) => Record<string, unknown>;
  receipt: (
    data: Record<string, unknown>,
    payload?: Record<string, unknown>,
  ) => ReactNode;
};

export function AdminAction({
  scope,
  path,
  credentialLabel,
  submitLabel,
  children,
  payload,
  receipt,
}: Action) {
  const active = useRef<AbortController | null>(null);
  const password = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<{ ok: boolean; message: ReactNode }>({ ok: false, message: "" });
  useEffect(
    () => () => {
      active.current?.abort();
      active.current = null;
    },
    [],
  );

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (
      !password.current ||
      active.current ||
      (typeof scope === "string"
        ? !secureAdminOrigin(window.location) || result.ok
        : !canInspect(scope, window.location))
    )
      return;
    const token = password.current.value;
    password.current.value = "";
    const fail = (message: string) => setResult({ ok: false, message });
    if (!/^[!-~]{1,4096}$/.test(token))
      return fail("请仅输入管理令牌，不含空格或 Bearer 前缀。");
    let data;
    try {
      data = payload?.(new FormData(event.currentTarget));
    } catch {
      return fail("请核对 Release ID、版本和 UTC 起止时间。");
    }
    const controller = new AbortController();
    active.current = controller;
    setBusy(true);
    setResult({ ok: false, message: "" });
    const uncertain = scope === "investigation"
      ? "无法确认操作结果。请先刷新调查并核对调查列表。"
      : scope === "notification"
      ? "无法确认是否已排队，请先刷新通知状态，避免重复投递。"
      : payload
      ? "无法确认登记结果。请核对记录，重试时沿用相同的发布与部署 ID。"
      : "未能完成连接测试，请核对配置后重试。";
    const timeout = window.setTimeout(() => controller.abort(), 15000);
    try {
      const res = await fetch(path, {
        method: "POST",
        mode: "same-origin",
        credentials: "omit",
        redirect: "error",
        referrerPolicy: "no-referrer",
        cache: "no-store",
        signal: controller.signal,
        headers: {
          Authorization: "Bearer " + token,
          ...(data ? { "Content-Type": "application/json" } : {}),
        },
        body: data ? JSON.stringify(data) : undefined,
      });
      if (active.current !== controller) return;
      if (res.status === 401) return fail("管理令牌未通过验证，请重新输入。");
      if (scope === "investigation" && res.status === 409)
        return fail("调查状态已变化或操作不可用，请刷新调查。");
      if (scope === "notification" && res.status === 409)
        return fail("通知状态已变化或不可重试，请刷新通知状态。");
      if (res.status === 409)
        return fail(
          payload
            ? "发布或部署记录冲突，请核对 ID 与已有版本。"
            : "映射版本已变化，请重新查询并核对目标。",
        );
      if (res.status === 404 && !payload)
        return fail("映射不存在或服务不支持版本校验，请重新查询。");
      if (res.status === 400 || res.status === 422)
        return fail("请求未通过校验，请核对范围与字段。");
      if (!res.ok) return fail(uncertain);
      const response: unknown = await res.json();
      if (active.current === controller)
        setResult({
          ok: true,
          message: receipt(object(object(response).data), data),
        });
    } catch {
      if (active.current === controller) fail(uncertain);
    } finally {
      window.clearTimeout(timeout);
      if (active.current === controller) {
        active.current = null;
        setBusy(false);
      }
    }
  }
  return (
    <form
      className="admin-action"
      autoComplete="off"
      onSubmit={submit}
      onInput={() => {
        if (result.message) setResult({ ok: false, message: "" });
      }}
    >
      <fieldset disabled={busy || (typeof scope === "string" && result.ok)}>
        {children}
        <div className="admin-submit">
          <label>
            {credentialLabel}
            <input ref={password} type="password" autoComplete="off" required />
          </label>
          <button className="primary">
            {busy ? "正在提交…" : submitLabel}
          </button>
        </div>
      </fieldset>
      {result.message && (
        <p
          className={result.ok ? "action-result" : "notice"}
          role={result.ok ? "status" : "alert"}
        >
          {result.message}
        </p>
      )}
    </form>
  );
}

export function ConnectionTest({
  scope,
  id,
  version,
  source,
}: {
  scope: MappingScope;
  id: string;
  version: number;
  source: string;
}) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "取消测试" : "测试"} {source} 连接
      </button>
      {open && (
        <AdminAction
          scope={scope}
          path={`/api/v1/data-source-mappings/${id}/connection-test-at-version?expected_version=${version}`}
          credentialLabel="连接测试令牌"
          submitLabel="确认测试"
          receipt={(row) => {
            if (row.connectivity !== "CONNECTED") throw new Error();
            if (row.permission === "DENIED")
              return "连接可达，读取权限被拒绝。";
            if (row.permission === "UNKNOWN")
              return "连接可达，读取权限未确认。";
            if (row.permission !== "GRANTED") throw new Error();
            return "连接正常，固定探测路径允许读取。";
          }}
        >
          <p>
            测试 {source} 映射 v{version}。只访问已登记的固定路径。
          </p>
        </AdminAction>
      )}
    </>
  );
}

function registration(form: FormData, scope: MappingScope) {
  const field = (key: string) => String(form.get(key) ?? "").trim();
  const start = new Date(field("start") + "Z"),
    end = new Date(field("end") + "Z");
  if (
    !isID(field("release")) ||
    !Number.isFinite(start.getTime()) ||
    !Number.isFinite(end.getTime()) ||
    start > end
  )
    throw new Error();
  return {
    ...scope,
    register_release: true,
    release_id: field("release").toLowerCase(),
    external_deployment_id: field("external"),
    version: field("version"),
    commit_sha: field("sha").toLowerCase(),
    image_digest: field("digest"),
    status: field("status"),
    instance_count: Number(field("instances")),
    started_at: start.toISOString(),
    finished_at: end.toISOString(),
  };
}

export function ReleaseRegistration({ scope }: { scope: MappingScope }) {
  const [open, setOpen] = useState(false);
  const release = useRef<HTMLInputElement>(null);
  if (!canInspect(scope, window.location)) return null;
  return (
    <div className="release-registration">
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "关闭发布登记" : "登记发布记录"}
      </button>
      {open && (
        <AdminAction
          scope={scope}
          path="/api/v1/deployment-events"
          credentialLabel="发布登记令牌"
          submitLabel="确认登记"
          payload={(form) => registration(form, scope)}
          receipt={(row, data) => {
            if (
              !data ||
              typeof row.id !== "string" ||
              !isID(row.id) ||
              row.source_system !== "manual" ||
              row.project_id !== scope.project_id ||
              row.service_id !== scope.service_id ||
              row.environment !== scope.environment ||
              row.release_id !== data.release_id ||
              row.status !== data.status ||
              !["MATCHED", "UNVERIFIED"].includes(
                String(row.source_consistency),
              )
            )
              throw new Error();
            return (
              "已登记部署 " +
              row.id +
              (row.source_consistency === "UNVERIFIED"
                ? " · 缺少独立核验，仍需检查发布来源。"
                : " · 发布来源一致。")
            );
          }}
        >
          <h3>登记 Release 与部署事实 · {scope.environment}</h3>
          <p className="muted">
            仅记录已结束的部署，不触发发布。新版本请生成 ID，已有版本请填原 ID
            和完全一致的发布信息。请勿填写令牌、日志或地址。
          </p>
          <div className="config-grid">
            <label>
              Release ID
              <input ref={release} name="release" required placeholder="UUID" />
            </label>
            <button
              type="button"
              onClick={() => {
                if (release.current) {
                  release.current.value = crypto.randomUUID();
                  release.current.dispatchEvent(new Event("input", { bubbles: true }));
                  release.current.focus();
                  release.current.select();
                }
              }}
            >
              生成新 Release ID
            </button>
            <label>
              外部部署 ID
              <input
                name="external"
                required
                pattern="[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}"
              />
            </label>
            <label>
              发布版本
              <input
                name="version"
                required
                pattern="[A-Za-z0-9][A-Za-z0-9._+\-]{0,127}"
                placeholder="v1.2.0"
              />
            </label>
            <label>
              Commit SHA
              <input
                name="sha"
                required
                pattern="([a-fA-F0-9]{40}|[a-fA-F0-9]{64})"
                title="40 或 64 位十六进制提交 ID"
              />
            </label>
            <label>
              镜像摘要（可选）
              <input
                name="digest"
                pattern="sha256:[a-f0-9]{64}"
                placeholder="sha256:…"
              />
            </label>
            <label>
              部署状态
              <select name="status">
                <option value="SUCCEEDED">成功</option>
                <option value="FAILED">失败</option>
                <option value="ROLLED_BACK">已回滚</option>
              </select>
            </label>
            <label>
              实例数
              <input
                type="number"
                name="instances"
                required
                min={1}
                max={2147483647}
                defaultValue={1}
              />
            </label>
            <label>
              开始时间 UTC
              <input type="datetime-local" step="1" required name="start" />
            </label>
            <label>
              结束时间 UTC
              <input type="datetime-local" step="1" required name="end" />
            </label>
          </div>
        </AdminAction>
      )}
    </div>
  );
}
