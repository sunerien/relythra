import { AdminAction } from "./AdminAction";
import { secureAdminOrigin } from "./mappingInspection";
import { useState } from "react";
import { parseNotificationStatus } from "./investigation";
import { useReadResource } from "./useReadResource";

const channels = { FEISHU: "飞书", WECHAT_WORK: "企业微信" };
const failures = new Map([
  ["timeout", "投递超时，请核对群消息。"],
  ["lease_expired", "投递结果未确认，请核对群消息。"],
  ["unavailable", "渠道暂不可用，请检查网络和群消息。"],
  ["rate_limited", "渠道限流，请稍后重试。"],
  ["blocked", "出站请求被拦截，请核对网络策略。"],
  ["rejected", "渠道拒绝投递，请核对机器人配置。"],
  ["invalid_message", "消息未通过安全检查，请核对报告。"],
  ["invalid_response", "回执异常，请核对群消息。"],
]);
const labels = {
  PENDING: "等待发送",
  SENDING: "发送中",
  SENT: "已发送",
  FAILED: "发送失败",
};

function RetryNotification({
  id, channel, version, attempt,
}: {
  id: string;
  channel: keyof typeof channels;
  version: number;
  attempt: number;
}) {
  const [open, setOpen] = useState(false);
  const name = channels[channel];
  if (!secureAdminOrigin(window.location)) {
    return <p className="muted">请通过本机或 HTTPS 工作台重试通知。</p>;
  }
  return (
    <div className="notification-retry">
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "收起重试"  : `重试${name}通知`}
      </button>
      {open && (
        <AdminAction
          scope="notification"
          path={`/api/v1/investigations/${id}/notification-status/retry`}
          credentialLabel={`${name}重试令牌`}
          submitLabel="确认重发"
          payload={() => ({ channel, message_version: version, attempt })}
          receipt={(row) => {
            if (row.channel !== channel || row.message_version !== version ||
                row.attempt !== attempt + 1 || row.status !== "PENDING")
              throw new Error();
            return `${name}通知已排队，请刷新通知状态确认投递结果。`;
          }}
        >
          <p>仅重发{name}通知。超时后可能重复送达，请先核对群消息。</p>
        </AdminAction>
      )}
    </div>
  );
}

function DeliveryRecords({ id }: { id: string }) {
  const { resource, retry } = useReadResource(
    "/api/v1/investigations/" + id + "/notification-status",
    parseNotificationStatus,
    id,
  );
  const data = resource.state === "ready" ? resource.data : null;
  return (
    <>
      {resource.state === "loading" && <p role="status">正在读取通知记录…</p>}
      {resource.state === "error" && (
        <p role="alert">通知状态加载失败，仍可查看诊断和证据。</p>
      )}
      {data && !data.rows.length && (
        <p role="status" className="muted">
          {data.hasReport
            ? "正式报告尚无通知记录。"
            : "暂无与当前调查状态匹配的正式报告。"}
        </p>
      )}
      {data && data.rows.length > 0 && (
        <>
          <p className="muted">
            每个渠道显示最新版本的最后一次尝试。已发送不代表已读。
          </p>
          <ul className="notification-records">
            {data.rows.map((row) => (
              <li key={row.channel}>
                <div className="section-heading">
                  <strong>{channels[row.channel]}</strong>
                  <span
                    className={row.status === "SENT" ? "badge" : "badge warning"}
                    data-level={row.status}
                  >
                    {labels[row.status]}
                  </span>
                </div>
                <span>版本 {row.version} · 第 {row.attempt} 次尝试</span>
                <span className="muted">
                  更新于 UTC{" "}
                  <time className="mono" dateTime={row.updatedAt}>
                    {new Date(row.updatedAt).toISOString()}
                  </time>
                </span>
                {row.status === "FAILED" && failures.has(row.failure) && (
                  <p className="notice">{failures.get(row.failure)}</p>
                )}
                {row.status === "FAILED" && row.canRetry && (
                  <RetryNotification
                    key={`${id}:${row.version}:${row.attempt}`}
                    id={id}
                    channel={row.channel}
                    version={row.version}
                    attempt={row.attempt}
                  />
                )}
              </li>
            ))}
          </ul>
        </>
      )}
      <button
        aria-disabled={resource.state === "loading"}
        onClick={() => {
          if (resource.state !== "loading") retry();
        }}
      >
        {resource.state === "error" ? "重试通知状态" : "刷新通知状态"}
      </button>
    </>
  );
}

export default function NotificationStatus({ id }: { id: string }) {
  const [open, setOpen] = useState(false);
  return (
    <section className="notifications" aria-labelledby="notification-heading">
      <div className="section-heading">
        <h2 id="notification-heading">正式报告通知</h2>
        <button
          aria-expanded={open}
          aria-controls="notification-records"
          onClick={() => setOpen(!open)}
        >
          {open ? "收起通知状态" : "查看通知状态"}
        </button>
      </div>
      <div id="notification-records" hidden={!open}>
        {open && <DeliveryRecords id={id} />}
      </div>
    </section>
  );
}
