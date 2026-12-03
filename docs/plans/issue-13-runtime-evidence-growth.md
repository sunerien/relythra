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


## PR #126 序列化容量评审修正

评审指出，100 个 raw cgroup 即使每个只有两个样本，重复携带真实 Prometheus query-range URL 后仍可能超过单条 Evidence 的 64 KiB 预算，使整批持久化返回 `evidence_persist_failed`。

- 在 `internal/evidence/runtime_test.go` 复现 100 个 raw cgroup、完整来源 URL、两个端点样本导致的规范化失败，并验证 OOM 窗口与显式 mapped peer 混合时的行为。
- `test/fixtures/runtime-source-references.json` 固定演示网关的 memory/OOM 来源 URL。`internal/connector/prometheus/client_test.go` 通过真实 Connector 和受控 HTTP transport 核验夹具与实际生成的 URL 一致。
- 在 `internal/evidence/runtime.go` 沿用样本与 OOM 窗口压缩。压缩到下限后仍超预算时，按规范排序从末尾省略 raw cgroup 测量及其派生 OOM 窗口，每次按 JSON 实际大小重新核算。保留显式映射 peer 关系，并记录 `omitted_raw_cgroups`、`runtime_raw_cgroups_truncated`、`runtime_evidence_payload_truncated` 和 `PARTIAL`。
- 来源可用标记在预算计算前赋值，各模板使用独立缺口列表。回归断言保留测量的完整来源和首末样本、OOM 最新窗口、原始结果无修改及输入乱序后的哈希稳定性。
- 验证使用专项 Go 回归、`make check`、Gitleaks、`git diff --check` 和最终 HEAD 的三项远程必需 CI。单独 revert 本次评审修正提交可恢复先前容量处理。

实现选择以保留现有逐测量来源契约为依据，在超限记录中明确呈现实体省略。省略仅影响对应模板的容量受限结果，完整查询仍可通过 `RawReference` 核验。


## PR #126 演示容量评审修正

实体省略保护了证据持久化，但演示增长目标也可能被省略。演示必须在注入前确认全部候选能保留，才能要求后续持久化增长。

- `test/fixtures/runtime-demo-memory-capacity.json` 给出演示固定来源的保守容量包络，限制 64 个 raw cgroup 和 400 字节来源引用。该限制只服务演示前置条件。
- `internal/evidence/runtime_test.go` 使用同一夹具与真实 Evidence 规范化器，验证最长来源包络、纳秒时间、数值边界、实例元数据与缺口下，所有 64 个候选均保留。把容量改为 100 时该回归实际失败，省略 29 个实体。
- `scripts/demo-assert.py` 在 Worker 查询上限之外核验序列化容量。预热完成后、注入前以及触发告警前重新检查，超限即明确拒绝运行增长验收。`scripts/demo_artifacts_test.py` 通过正常入口验证 100 条会被拒绝、共享安全容量会被接受。
- `scripts/demo-smoke.sh` 接入触发告警前复核，`docs/demo.md` 同步两个预算。验证执行 Go 回归、全部演示 Python 测试、`make check` 与最终 HEAD 三项 CI。回滚本提交可撤销演示容量门槛及其回归。
