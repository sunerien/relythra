import { useState } from "react";
import { ConnectionTest } from "./AdminAction";
import ManagementLookup from "./ManagementLookup";
import {
  canInspect,
  mappingSources,
  parseMappings,
  type MappingScope,
} from "./mappingInspection";

function MappingLookup({ scope }: { scope: MappingScope }) {
  // One more than the maximum so a full set still has an empty next_cursor.
  const query = new URLSearchParams({
    project_id: scope.project_id,
    service_id: scope.service_id,
    environment: scope.environment,
    limit: String(mappingSources.length + 1),
  });
  return (
    <ManagementLookup
      key={query.toString()}
      subject="映射"
      scope={scope}
      path={"/api/v1/data-source-mappings?" + query}
      parse={(data) => parseMappings(data, scope)}
    >
      {(rows) => (
        <div role="status">
          {rows.length ? (
            <>
              <ul className="mapping-results">
                {rows.map((row) => (
                  <li key={row.source}>
                    <strong className="mono">{row.source}</strong>
                    <span>
                      映射 v{row.version} · {row.templates} 个模板 ·{" "}
                      {row.configured ? "已登记凭据引用" : "未登记凭据引用"}
                    </span>
                    {row.labelCheck && <span>{row.labelCheck}</span>}
                    {row.id && (
                      <ConnectionTest
                        scope={scope}
                        id={row.id}
                        version={row.version}
                        source={row.source}
                      />
                    )}
                  </li>
                ))}
              </ul>
              {rows.length < mappingSources.length && (
                <p>
                  未登记 ·{" "}
                  {mappingSources
                    .filter((name) => !rows.some((row) => row.source === name))
                    .join("、")}
                </p>
              )}
            </>
          ) : (
            <p>当前范围没有已登记的数据源映射。</p>
          )}
          <p className="muted">
            历史采集配置可能不同。查询后可单独测试当前版本的连接。
          </p>
        </div>
      )}
    </ManagementLookup>
  );
}

export default function MappingPanel({ scope }: { scope: MappingScope }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="mapping-inspection">
      <button aria-expanded={open} onClick={() => setOpen(!open)}>
        {open ? "关闭映射核对" : "核对数据源映射"}
      </button>
      {open &&
        (canInspect(scope, window.location) ? (
          <MappingLookup scope={scope} />
        ) : (
          <p className="notice">请核对调查范围，并使用 HTTPS 或本机回环地址访问工作台。</p>
        ))}
    </div>
  );
}
