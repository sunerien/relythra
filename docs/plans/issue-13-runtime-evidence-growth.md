# Issue #13 持久化 Runtime 增长证据 Smoke 计划

**目标**：在隔离 Compose 故障演练中，不只确认 Prometheus 看到了注入后的 raw cgroup 增长，还要确认同一 Investigation 的 Worker Runtime Evidence 保留该增长序列。

**需求依据**：Issue #13 要求资源证据可回到原始来源核验，并按容器实例保留；当前演示没有服务级 cgroup 映射，因此本切片只确认稳定 opaque CONTAINER ID 与 raw cgroup 摘要对应且增长样本被持久化，不推断服务身份。

## 实施范围

- `internal/connector/runtime/collector.go`、`internal/worker/collection.go`：按查询窗口和统一 20,000 点预算计算每个 Runtime 模板的 `MaxSeries`/`MaxPoints`；短窗口可用更多实体，最长窗口仍严格有界。
- `scripts/demo-smoke.sh`：把 latency 预热移到注入前；触发告警前等待 raw cgroup 历史覆盖至少两个 Worker 两分钟查询步长，并用与 Worker 相同聚合表达式确认 cAdvisor 序列数量不超过实际短窗上限。注入后通过 Prometheus range query 确认同一 cgroup 有基线与后续增长样本，只等待 90 秒，使 alert-relative 网格在告警前包含增长后求值且保持基线在五分钟回看窗内，再将快照传给首次 Webhook 的 Runtime Evidence 断言。
- `scripts/demo-assert.py`：Runtime timeline 检查收集到的所有 Runtime Evidence 时，同时验证 container memory Evidence 中存在与基线 raw cgroup 对应的 opaque container identity，以及满足阈值的历史与增长样本。
- `scripts/demo_assertions.py`、`scripts/demo_runtime_test.py`：增加纯函数及回归测试；验证 hash 身份关联、时间线样本增长、错误身份、映射状态、服务字段、非法/不足样本。
- 更新 demo 文档，明确覆盖 Worker 持久化路径后的能力边界。

## 验收与验证

- Runtime Evidence 必须属于同一 Investigation，模板必须是 `prometheus.runtime.container.memory.v1`，来源为允许的 Prometheus query_range。
- 只接受 `entity_type=CONTAINER`、`host_id=demo-host`、`mapping_status=raw_cgroup_only`、无 `service` 字段且与 raw cgroup SHA-256 前 8 字节摘要一致的实体。
- Latency 预热在内存注入前完成。触发告警前确认 cAdvisor 内存序列数量不超过实际 Worker 短窗序列上限；超限时显式失败。注入后确认增长并等待 90 秒，再触发告警，确保 alert-relative 网格中告警前至少有一个注入后的求值点，同时基线仍在五分钟回看窗内。
- 触发告警前，同一 raw cgroup 必须同时存在基线值附近样本与之后增加至少 16 MiB 的 Prometheus range query 样本。
- 同一持久化 measurement 至少包含基线附近及其后样本，最大值比基线增加至少 16 MiB；所有样本 finite、非负且时间戳有效。
- 执行演示断言单测、脚本语法、Compose 配置渲染、后端检查和秘密扫描；远程 Compose smoke 是最终运行证据。

## 风险与回滚

风险为 `standard`：Worker 的 Runtime 查询预算分配调整为按时间窗使用统一固定总点数上限；查询仍为固定、只读模板，最长窗口不增大 20,000 点预算。单个 PR revert 可恢复旧的每模板预算。演示断言和文档随之回滚。
