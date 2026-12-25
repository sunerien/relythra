import { useState } from "react";
import { parseTextEvidence, type Evidence } from "./investigation";
import "./textEvidence.css";

type Preview = NonNullable<ReturnType<typeof parseTextEvidence>>;

function Logs({ data }: { data: Extract<Preview, { kind: "logs" }> }) {
  const [filter, setFilter] = useState("");
  const needle = filter.toLowerCase();
  const matches = data.entries.filter((entry) =>
    entry.line.content.toLowerCase().includes(needle),
  );
  return (
    <>
      <div className="section-heading">
        <h3>日志片段 · UTC</h3>
        <span className="muted" role="status">
          {matches.length} / {data.entries.length} 条
        </span>
      </div>
      {data.more && (
        <p className="notice">还有未采集的日志，仅显示当前快照。</p>
      )}
      {data.skew && <p className="notice">检测到时间偏差，请核对观测窗口。</p>}
      {data.entries.length === 0 ? (
        <p>
          {data.empty && !data.partial && !data.more
            ? "此查询没有返回日志。"
            : "此快照没有可显示的日志行。"}
        </p>
      ) : (
        <>
          <label>
            筛选已存日志
            <input
              type="search"
              value={filter}
              onChange={(event) => setFilter(event.target.value)}
              placeholder="按正文筛选，忽略大小写"
            />
          </label>
          {!matches.length && <p>已存日志中没有匹配项。</p>}
          <ol>
            {matches.map(({ time, line, outside, index, labels }) => (
              <li key={index}>
                <div className="section-heading">
                  <time className="mono" dateTime={time}>
                    {time.slice(0, -1).replace("T", " ")}
                  </time>
                  {outside && <span className="badge warning">超出时间窗</span>}
                  {line.truncated && (
                    <span className="badge warning">日志行已截断</span>
                  )}
                </div>
                <pre>{line.content}</pre>
                {labels.length > 0 && (
                  <details>
                    <summary>日志标签</summary>
                    {labels.map((label) => (
                      <code key={label}>{label}</code>
                    ))}
                  </details>
                )}
              </li>
            ))}
          </ol>
        </>
      )}
    </>
  );
}

function lineKind(line: string) {
  if (
    line.startsWith("@@") ||
    line.startsWith("diff --git ") ||
    line.startsWith("--- ") ||
    line.startsWith("+++ ")
  )
    return "header";
  if (line.startsWith("+")) return "added";
  if (line.startsWith("-")) return "removed";
}

function DiffText({ content }: { content: string }) {
  // Keep the entire retained text without building thousands of DOM nodes.
  const lines = content.split("\n", 501);
  return (
    <pre className="diff-body" tabIndex={0} aria-label="变更正文">
      {lines.length > 500
        ? content
        : lines.map((line, index) => (
            <span key={index} data-kind={lineKind(line)}>
              {line}
              {index < lines.length - 1 ? "\n" : ""}
            </span>
          ))}
    </pre>
  );
}

function Diff({ data }: { data: Extract<Preview, { kind: "diff" }> }) {
  const [index, setIndex] = useState(-1);
  const file = data.files[index];
  const selected = file ? file.patch : data.diff;
  const snapshotTruncated = data.truncated && !selected?.truncated;
  return (
    <>
      <div className="section-heading">
        <h3>代码变更 · GitHub</h3>
        <span className="muted">已存 {data.files.length} 个文件</span>
      </div>
      {(snapshotTruncated || data.omitted > 0) && (
        <div className="notice">
          {snapshotTruncated && <p>此快照有内容被截断。</p>}
          {data.omitted > 0 && <p>已省略 {data.omitted} 个文件</p>}
        </div>
      )}
      {data.files.length > 0 && (
        <label>
          查看变更
          <select
            value={index}
            onChange={(event) => setIndex(Number(event.target.value))}
          >
            <option value={-1}>提交 Diff</option>
            {data.files.map((item, i) => (
              <option key={i} value={i}>
                {item.name}
              </option>
            ))}
          </select>
        </label>
      )}
      {file && (
        <div className="section-heading">
          <strong className="mono">{file.name}</strong>
          <span className="mono">
            +{file.additions} / −{file.deletions}
          </span>
        </div>
      )}
      {selected?.truncated && <p className="notice">当前内容已截断</p>}
      {!selected ? (
        <p>{file ? "此文件未留存补丁。" : "未留存提交 Diff。"}</p>
      ) : selected.content ? (
        <DiffText key={index} content={selected.content} />
      ) : (
        <p>已存变更正文为空。</p>
      )}
    </>
  );
}

export default function TextEvidence({ item }: { item: Evidence }) {
  const data = parseTextEvidence(item);
  if (!data) return null;
  if (data.kind === "gap")
    return <p className="notice">采集缺口 · {data.reason}</p>;
  if (data.kind === "invalid")
    return <p className="notice">无法解析此快照，请核对下方观测摘要。</p>;
  return (
    <div className="text-evidence">
      {data.kind === "logs" ? <Logs data={data} /> : <Diff data={data} />}
    </div>
  );
}
