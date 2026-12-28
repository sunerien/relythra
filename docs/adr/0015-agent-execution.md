# ADR 0015 有界的只读 Agent 执行

状态为提议，关联 Issue #18、[ADR 0002](0002-domain-persistence.md)、[ADR 0010](0010-investigation-collection-dispatch.md) 和 [ADR 0014](0014-rule-reports.md)。风险为 high。

## 执行范围

沿用每次 Investigation 对应的唯一 PostgreSQL 任务。Webhook 仍只登记，Worker 领取后推进 RECEIVED → MATCHED → COLLECTING → HYPOTHESIZING → VERIFYING → COMPLETED 或 INSUFFICIENT_EVIDENCE。任何非终态可进入 FAILED。每次转换锁定任务和调查，校验租约、状态和版本，由数据库触发器写审计。去掉 Grafana 路径重复写入的初始审计，已有数据不改动。终态需要重新调查时沿用独立 attempt，网络重试只增加任务领取次数。

仅 COLLECTING 可以调工具。项目、服务、环境和部署由调查上下文提供，采集前校验映射范围。拓扑、发布和部署读取使用本地登记快照，不开放可传入任意 ID 的跨对象工具。后两步沿用规则候选和证明策略，恢复时直接从相应阶段重新计算，不再发起采集。最终报告、输入清单、终态和任务在同一事务提交。

## 注册表与预算

所有调用版本为 `agent-v1`，只允许下表操作。Prometheus 和 Loki 按登记的单个模板解析参数与结果契约。Runtime 把工作负载、节点和事件作为同一批采样，内部请求仍走固定模板。GitHub 每个有效部署单独一条调用。未映射、缺少依赖和没有可用部署时保留缺口，不向其他端点探测。

| 操作 | 来源与约束 | 结果校验 | 单次时限 |
| --- | --- | --- | --- |
| query_metric_template | Prometheus，最多 6 小时，步长 2 分钟 | 模板、范围、毫秒窗口、步长、2 条序列、每条最多 181 点 | 15 秒 |
| query_log_template | Loki，最近 2 小时，固定倒序单页 | 模板、窗口、方向、最多 20 条，脱敏前后各 32 KiB | 15 秒 |
| get_workload_state | 已授权的 Docker Compose 模板包和同作用域底层映射 | 服务、环境、主机、映射版本、窗口、步长和有界批量证据 | 90 秒 |
| get_code_diff | GitHub，最多 4 个关联部署 | 部署 ID、Commit SHA、仓库归属及有界变更快照 | 80 秒 |

调查最多推进五次，任务最多领取五次。从首次领取开始计算 15 分钟，包含退避和重启，续租不重置。每次调查最多 40 次工具调用，失败也计入。Worker 新写入不得使调查超过 100 条证据，超出时回滚当前批次。既有超长时间线仍遵循截断规则。没有模型工具，token 和费用上限均为零。未开放自由查询、写操作、Shell 或通用 HTTP 入口。

## 部署核验与观测时段

每轮采集在调用工具前，持有效租约把 `observation_plan` 写入本次调查的采集任务。请求起点为告警前 5 分钟，恢复时间已知时请求终点为恢复后 5 分钟，持续告警省略 `requested_end`。有效终点取请求终点与当前时刻的较早值，`end_bound` 标明 `recovery` 或 `current_time`。有效起点最多向前取 6 小时。重试更新本轮计划，恢复分析阶段沿用已保存计划。这里描述全局时段，各来源仍按各自预算裁剪，复用的成功调用保留原始时段。

时间线在同一数据库快照读取 `deployment_coverage`，与证据筛选和分页独立。对当前选择按开始时间和 UUID 升序核对，沿用前 4 个部署的 GitHub 读取预算。每个部署按最近一次 `get_code_diff` 的审计结果及关联证据分类。

- `verified` 要求调用成功，且关联同一调查、部署 ID 和提交的完整 GitHub 证据。相同提交的不同部署各自核验。
- `failed` 表示调用失败、只留下缺口或证据不完整。失败原因经过固定分类，保留可用证据 ID。
- `unexamined` 表示未完成检查，原因包括未映射、缺少修订、限流、候选上限与调查预算耗尽。超出匹配上限的部署只有数量，`omitted` 单列并计入未检查总数。

实时诊断、历史报告和模型排序均不得把未完成的比较作为唯一触发变更。完成时把核验明细和时段写入不可变输入清单及报告。回放仅按清单重建并逐项比对，旧清单省略该字段。硬预算耗尽仍终止调查，时间线提供可用的核验进度。

## 故障与审计

- 正常租约 60 秒，每 20 秒续租。失去租约立即取消，旧持有者无法写入证据、推进状态或结束调用。外部读取期间不持有事务锁。取消和预算用尽会终止调查，若数据库不可用，则由下一次领取处理过期租约。
- 工具先持久化 STARTED。仅记录版本化映射和模板标识、部署 ID、窗口等有界参数。结果保存证据 ID 数组，首条引用为 `evidence:<UUID>`，通过同一调查的 Evidence 回查原始来源。新证据同时记录调用 ID，按内容去重时保留旧证据的原始归属。没有返回数据时可无引用。不得把查询原文、地址、SecretRef、租约令牌、任意异常或模型输入复制进审计。
- 查询超时、限流、网络和临时不可用等明确暂态错误才允许重试。退避从 5 秒倍增，尊重更长的限流等待，超过剩余预算立即失败。已成功的同一映射版本、模板、依赖版本与部署读取不会重发，保留原时间窗。新调用按当前允许窗口采集。认证拒绝、非法参数、结果不匹配和未知错误终止。混合错误的 Runtime 包优先处理永久失败。已提交的证据保留。
- 崩溃后无结果的在途调用记为失败，重新领取可能再次执行只读请求。已有证据但调用未完成时无法确定完整性，回收事务把调用、任务和调查一起标记失败，保留引用。终态不可复活。任何时候都不承诺外部读取恰好一次。

## 运行与升级

暂停接入并排空旧 Worker，执行独立迁移 `000015_agent_execution.sql`，更新 API 和 Worker，再恢复接入。新增可空截止时间和三个索引，普通建索引可能阻塞大表写入，升级前评估维护窗口。旧记录不回填。避免新旧 Worker 混跑。回退前暂停并排空，保留新增列、索引、证据和审计。没有在途任务时可回退程序，优先前滚修复。仅在空闲的隔离库验证 Down，降级会移除时间预算和索引。

升级部署核验时，暂停接入并排空在途任务，执行 `000018_collection_window.sql`，依次更新 API、Worker 和工作台。确认重复迁移成功，打开旧报告并检查新调查的观测计划和核验状态。旧报告无需回填。回退时暂停并排空后同步回退程序，保留可空列、历史报告和审计。旧版读取器无法显示核验详情，优先前滚修复。存在未封存的观测计划时拒绝降级，避免丢失失败任务记录。

Worker 的 `/metrics` 按数据库最近五分钟已提交的记录输出 `relythra_agent_transitions_5m` 与 `relythra_agent_tool_calls_5m`。多副本读同一窗口，应取 max。监控只使用固定标签。检查 `relythra_agent_audit_available` 与 `relythra_agent_expired_leases`，结合 [Prometheus 告警](../../deploy/demo/agent-rules.yaml) 定位终态失败、工具失败、租约积压和审计读取故障。告警仅在演示 Prometheus 内计算，不发送通知。

可在专用测试库运行以下只读查询，按同一调查核对工具审计和证据。原始内容仍由受控证据读取路径提供。

```sql
SELECT t.investigation_id, t.tool_name, t.tool_version, t.status,
       t.started_at, t.duration_ms, t.error_code, e.id AS evidence_id, e.source_type
FROM tool_calls t
LEFT JOIN LATERAL jsonb_array_elements_text(t.result_summary->'evidence_ids') ref(id) ON true
LEFT JOIN evidence e ON e.investigation_id=t.investigation_id AND e.id::text=ref.id
WHERE t.tool_version='agent-v1'
ORDER BY t.started_at DESC LIMIT 50;
```
