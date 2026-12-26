import type { Evidence } from "./investigation";
import { containerMetric, parseRuntimeTopology } from "./containerSnapshot";
import type { ContainerScope } from "./containerSnapshot";
import "./runtimeTopology.css";

export default function RuntimeTopology({
  item,
  onFilter,
}: {
  item: Evidence;
  onFilter: (scope: ContainerScope) => void;
}) {
  const metric = containerMetric(item);
  if (!metric) return null;
  let snapshot;
  try {
    snapshot = parseRuntimeTopology(item);
  } catch {
    return <p className="notice">无法核对容器映射，请查看下方原始摘要。</p>;
  }
  const { service, environment, host, version, containers, rawCount } = snapshot;
  return (
    <section className="runtime-topology" aria-labelledby="topology-heading">
      <div className="section-heading">
        <h3 id="topology-heading">运行时拓扑</h3>
        <span className="muted">
          {metric} · {version ? "映射 v" + version : "未记录映射版本"}
        </span>
      </div>
      <p>查询服务 <strong>{service}</strong> · {environment}</p>
      <div className="topology-host">
        <span>宿主机 <strong className="mono">{host}</strong></span>
        {containers.length ? (
          <ul aria-label="显式映射的容器">
            {containers.map((row) => (
              <li key={row.id}>
                <div>
                  <strong className="mono">{row.id}</strong>
                  <span className="muted">
                    {row.samples ? row.samples + " 个样本" : "此指标无样本"}
                  </span>
                </div>
                <button
                  aria-label={"筛选容器 " + row.id}
                  onClick={() => onFilter({ host, container: row.id })}
                >
                  筛选容器
                </button>
              </li>
            ))}
          </ul>
        ) : (
          <p className="muted">本快照没有显式映射的容器。</p>
        )}
      </div>
      {rawCount > 0 && (
        <p className="notice">{rawCount} 条未映射的 cgroup 记录未列入服务。</p>
      )}
      <p className="muted">
        仅展示采集时的映射关系。样本数对应本份证据，不能据此判断容器是否在线。
      </p>
    </section>
  );
}
