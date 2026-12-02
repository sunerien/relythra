# Issue #13 综合 Runtime 诊断证据集成验证计划

**目标**：验证同一 Investigation 中的 Runtime Evidence 同时显示宿主机资源压力、目标容器内存递增与重启信号时，公开诊断 API 仍返回实例/主机各自独立的低置信度候选，并明确 peer 的健康状态尚未建立。

**架构**：使用生产 Runtime Connector 和受控 Prometheus/Loki fake 构造同宿主机、同服务下的目标与 peer 容器，以及三类宿主机趋势。将完整固定 Runtime 采集结果持久化至隔离 PostgreSQL schema，再调用公开 diagnosis API 校验候选作用域、Evidence ID、peer 单窗口趋势与不确定性缺口。

**技术栈**：Go、Runtime Connector、PostgreSQL、`net/http/httptest`。

**需求依据**：Issue #13 验收标准要求在一个容器异常与宿主机压力同时出现时，区分容器增长、宿主机压力、重启时间与 peer 对照；PR #120 定义 peer 对照只表达采样窗口的内存趋势，不将其称为健康实例。

## 全局约束

- 仅使用专用 PostgreSQL schema 和固定模板 fake，不访问公网或 Docker Socket。
- 诊断仍然只读；候选保持 `LOW`，不得将内存变化、重启或宿主机趋势解释为因果结论。
- Peer 只有“未观察到同窗口内存递增”的观测事实；必须保留 `peer_health_not_established`。
- Issue #13 的真实 Compose 故障注入与其它验收项仍未完成，PR 使用 `Refs #13`。

---

### Task 1：覆盖混合宿主机与容器 Runtime Evidence 的公开诊断结果

**文件**
- 新增：`docs/plans/issue-13-runtime-diagnostic-mix.md`
- 新增：`internal/api/runtime_diagnosis_mix_integration_test.go`

**接口**
- 输入：一个 Investigation、同一服务与宿主机下的两个显式映射容器、host CPU/available memory/load 趋势、容器 memory/start-time 样本和一条匹配重启的 Loki 日志。
- 产出：公开 diagnosis API 的 `HOST_RESOURCE_PRESSURE_SIGNAL`、`CONTAINER_MEMORY_GROWTH_SIGNAL` 与 `CONTAINER_RESTART_SIGNAL` 候选及其 Evidence ID。

**步骤**
1. 通过 `runtimeconnector.NewCollector` 生成固定 Runtime 结果：host CPU/load 递增、可用内存递减；目标容器 memory 递增且 start-time 变化；peer 容器 memory 不递增。
2. 先断言 collector 输出保留两个映射容器、同宿主机 peer 关系与重启日志事件，再使用 `PersistRuntimeEvidence` 写入隔离 PostgreSQL schema。
3. 请求 `GET /api/v1/investigations/{id}/diagnosis`，断言三个候选分别位于 host、目标容器范围，且支持 Evidence ID 与相应模板一致。
4. 断言全部候选保持 `LOW`，保留宿主机/重启因果不确定项；peer 快照只进入 `no_increasing_trend_container_ids`，并保留 `peer_health_not_established`。
5. 执行定向 PostgreSQL 测试、Backend 全量验证、`git diff --check` 和 gitleaks。

**验收标准**
- API 同时返回且可区分三个候选：宿主机压力、目标容器内存递增、目标容器重启信号。
- 各候选支持 Evidence ID 只来自对应 Runtime 模板，peer 快照绑定到内存 Evidence 与观测窗口。
- 输出不宣称 peer 健康，不提升置信度，不泄漏 cgroup 路径或来源链接。
- PostgreSQL 集成测试在 PR Backend CI 实际执行并通过。

**风险与回滚**：风险为 `low`，只新增集成测试与计划文档；无生产代码、schema、依赖或配置变更。Revert 本 PR 即可回滚。
