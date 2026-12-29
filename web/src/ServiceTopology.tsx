import { useRef, useState } from "react";
import { isID } from "./investigation";
import ManagementLookup from "./ManagementLookup";
import { canInspect, type MappingScope } from "./mappingInspection";
import { inCallCycle, parseServiceTopology } from "./serviceCalls";
import "./serviceTopology.css";

type Graph = ReturnType<typeof parseServiceTopology>;

function CallDirection({
  graph, scope,
}: {
  graph: Graph;
  scope: MappingScope;
}) {
  const [selected, setSelected] = useState(scope.service_id);
  const picker = useRef<HTMLSelectElement>(null);
  const node = graph.get(selected)!;
  const linked = node.callers.length + node.callees.length > 0;
  function select(id: string) {
    setSelected(id);
    picker.current?.focus();
  }
  function links(direction: "上游" | "下游", ids: string[]) {
    return (
      <div>
        <h4>{direction === "上游" ? "上游 · 调用此服务" : "下游 · 此服务调用"}</h4>
        {ids.length > 0 ? (
          <ul>
            {ids.map((id) => {
              const target = graph.get(id)!;
              return (
                <li key={id}>
                  <button
                    type="button"
                    aria-label={"查看" + direction + " " + target.slug}
                    onClick={() => select(id)}
                  >
                    {direction === "上游" ? target.slug : node.slug}
                    <span aria-hidden="true"> → </span>
                    {direction === "上游" ? node.slug : target.slug}
                  </button>
                </li>
              );
            })}
          </ul>
        ) : (
          direction === "上游" || node.complete
            ? <p className="muted">暂无已登记的{direction}调用。</p>
            : null
        )}
        {direction === "下游" && !node.complete && (
          <p className="notice">下游关系未知或登记不完整。</p>
        )}
      </div>
    );
  }
  return (
    <section className="service-topology" aria-label="服务调用拓扑">
      <h3>服务调用 · {scope.environment}</h3>
      <p className="muted">箭头从调用方指向被调用方。仅展示当前登记，不能据此判断实际流量或故障传播。</p>
      <div className="filters">
        <label>
          查看服务
          <select
            ref={picker}
            value={selected}
            onChange={(event) => setSelected(event.target.value)}
          >
            {Array.from(graph.values(), (item) => (
              <option key={item.id} value={item.id}>{item.slug}</option>
            ))}
          </select>
        </label>
        <button
          type="button"
          disabled={selected === scope.service_id}
          onClick={() => select(scope.service_id)}
        >
          返回调查服务
        </button>
      </div>
      <div role="status" className="call-status">
        <strong>{node.slug}</strong>
        {inCallCycle(graph, selected) && <span className="badge warning">此服务位于调用环路中</span>}
      </div>
      {!linked && node.complete ? (
        <p>当前登记中没有与此服务相连的调用。</p>
      ) : (
        <div className="call-directions">
          {links("上游", node.callers)}
          {links("下游", node.callees)}
        </div>
      )}
    </section>
  );
}

export default function ServiceTopology({ id, scope }: { id: string; scope: MappingScope }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mapping-inspection">
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "关闭服务调用" : "查看服务调用"}
      </button>
      {open && (isID(id) && canInspect(scope, window.location) ? (
        <ManagementLookup
          key={[id, scope.project_id, scope.service_id, scope.environment].join("/")}
          scope={scope}
          subject="服务调用"
          path={`/api/v1/investigations/${id}/service-topology`}
          parse={(value) => parseServiceTopology(value, id, scope)}
        >
          {(graph) => <CallDirection graph={graph} scope={scope} />}
        </ManagementLookup>
      ) : (
        <p className="notice">请核对调查范围，并使用 HTTPS 或本机回环地址访问工作台。</p>
      ))}
    </div>
  );
}
