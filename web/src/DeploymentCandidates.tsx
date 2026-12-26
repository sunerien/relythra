import { useCallback, useState } from "react";
import {
  deploymentPageSize,
  maxDeploymentOffset,
  parseDeploymentPage,
} from "./deployment";
import { useReadResource } from "./useReadResource";
import "./deployment.css";

function utc(timestamp: string) {
  return new Date(timestamp).toISOString().slice(0, 19).replace("T", " ");
}

export default function DeploymentCandidates({
  id,
  onSelect,
  selected,
}: {
  id: string;
  onSelect: (id: string, opener: HTMLButtonElement) => void;
  selected: string;
}) {
  const [offset, setOffset] = useState(0);
  const decode = useCallback(
    (value: unknown) => parseDeploymentPage(value, offset),
    [offset],
  );
  const { resource, retry } = useReadResource(
    `/api/v1/investigations/${id}/timeline?source_type=DEPLOYMENT&limit=${deploymentPageSize}&offset=${offset}`,
    decode,
    id,
  );
  const page = resource.state === "ready" ? resource.data : null;
  return (
    <section className="deployments" aria-labelledby="deployment-heading">
      <div className="section-heading">
        <h2 id="deployment-heading">部署候选</h2>
        {page && <span className="muted">共 {page.total} 份快照</span>}
      </div>
      {resource.state === "loading" && <p role="status">正在读取部署快照…</p>}
      {resource.state === "error" && (
        <div className="failure" role="alert">
          <p>部署候选加载失败，请重试。</p>
          <button onClick={retry}>重试部署候选</button>
        </div>
      )}
      {page && page.items.length === 0 && (
        <p className="muted">
          {offset
            ? "本页暂无部署快照，请返回上一页。"
            : "本次调查未留存部署快照，无法据此排除部署影响。"}
        </p>
      )}
      {page && page.items.length > 0 && (
        <>
          <p className="muted">
            同一部署可有多份快照。时间重叠不能证明故障由该部署引起。
          </p>
          <ol start={offset + 1}>
            {page.items.map(({ id, start, end, completeness, facts }) => (
              <li key={id}>
                {facts ? (
                  <>
                    <div>
                      <strong>{facts.version}</strong>
                      <span className="mono">
                        {facts.environment} · {facts.commit.slice(0, 12)}
                      </span>
                    </div>
                    <div>
                      <span>{facts.status}</span>
                      <span className="mono">
                        ID {facts.eventID.slice(0, 8)} ·{" "}
                        <span>事件版本 {facts.revision}</span>
                      </span>
                    </div>
                    <div>
                      <span className="muted">开始 / 结束 · UTC</span>
                      <time className="mono" dateTime={start}>
                        {utc(start)}
                      </time>
                      {facts.finished ? (
                        <time className="mono" dateTime={end}>
                          {utc(end)}
                        </time>
                      ) : (
                        <span className="muted">未记录结束时间</span>
                      )}
                    </div>
                    <div>
                      <span
                        className={facts.warning ? "badge warning" : "badge"}
                      >
                        {facts.consistency}
                      </span>
                      {facts.conflicts && <span>{facts.conflicts} 不一致</span>}
                      <span className="mono">{completeness}</span>
                    </div>
                  </>
                ) : (
                  <p className="deployment-gap">
                    部署摘要不可用，请查看原始证据。
                  </p>
                )}
                <button
                  aria-label={`查看部署证据 ${id}`}
                  aria-pressed={selected === id}
                  onClick={(event) => onSelect(id, event.currentTarget)}
                >
                  查看部署证据
                </button>
              </li>
            ))}
          </ol>
        </>
      )}
      {(offset > 0 || page?.hasMore) && (
        <div className="pagination">
          <button
            aria-label="上一页部署快照"
            disabled={!offset}
            onClick={() => setOffset(offset - deploymentPageSize)}
          >
            上一页
          </button>
          <span role="status">第 {offset / deploymentPageSize + 1} 页</span>
          <button
            aria-label="下一页部署快照"
            disabled={!page?.hasMore || offset >= maxDeploymentOffset}
            onClick={() => setOffset(offset + deploymentPageSize)}
          >
            下一页
          </button>
        </div>
      )}
      {page?.hasMore && offset >= maxDeploymentOffset && (
        <p className="notice">已到时间线分页上限，仍有部署快照未展示。</p>
      )}
    </section>
  );
}
