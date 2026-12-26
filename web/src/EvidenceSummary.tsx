import { completenessStates, parseEvidenceSummary } from "./investigation";
import { useReadResource } from "./useReadResource";
import "./evidenceSummary.css";

const labels = {
  COMPLETE: "完整",
  PARTIAL: "部分",
  MISSING: "缺失",
  EXPIRED: "过期",
};

export default function EvidenceSummary({
  id,
  source,
  completeness,
  onFilter,
}: {
  id: string;
  source: string;
  completeness: string;
  onFilter: (source: string, completeness: string) => void;
}) {
  const { resource, retry } = useReadResource(
    `/api/v1/investigations/${id}/evidence-summary`,
    parseEvidenceSummary,
    id,
  );
  const rows = resource.state === "ready" ? resource.data.rows : null;
  return (
    <section className="evidence-summary" aria-labelledby="summary-heading">
      <div className="section-heading">
        <h2 id="summary-heading">证据来源概览</h2>
        {rows && <button onClick={retry}>刷新概览</button>}
      </div>
      {resource.state === "loading" && <p role="status">正在汇总证据来源…</p>}
      {resource.state === "error" && (
        <div className="failure" role="alert">
          <p>来源概览加载失败，仍可使用下方时间线。</p>
          <button onClick={retry}>重试来源概览</button>
        </div>
      )}
      {rows &&
        (rows.length === 0 ? (
          <p className="muted">本次调查尚无已存证据。</p>
        ) : (
          <>
            <p className="muted">
              统计本次调查的全部已存证据。选择数字可筛选下方时间线。
            </p>
            <table aria-label="各来源证据完整度">
              <thead>
                <tr>
                  <th scope="col">来源</th>
                  {completenessStates.map((state) => (
                    <th scope="col" key={state}>
                      {labels[state]}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map(({ source: name, counts, gaps }) => (
                  <tr key={name}>
                    <th scope="row">
                      {name}
                      {gaps > 0 && <span>采集缺口 {gaps} 条</span>}
                    </th>
                    {completenessStates.map((state) => (
                      <td key={state}>
                        {counts[state] ? (
                          <button
                            data-state={state}
                            aria-label={`${name} ${labels[state]} ${counts[state]} 条`}
                            aria-pressed={
                              name === source && state === completeness
                            }
                            onClick={() => onFilter(name, state)}
                          >
                            {counts[state]}
                          </button>
                        ) : (
                          0
                        )}
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
            {rows.some((row) => row.gaps > 0) && (
              <p className="muted">
                采集缺口已计入缺失。查询无结果也可能记为缺失。
              </p>
            )}
          </>
        ))}
    </section>
  );
}
