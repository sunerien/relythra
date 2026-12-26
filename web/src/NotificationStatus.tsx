import { useState } from "react";
import { parseNotificationStatus } from "./investigation";
import { useReadResource } from "./useReadResource";

const channels = { FEISHU: "飞书", WECHAT_WORK: "企业微信" };
const labels = {
  PENDING: "等待发送",
  SENDING: "发送中",
  SENT: "已发送",
  FAILED: "发送失败",
};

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
