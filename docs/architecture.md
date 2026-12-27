# 一条告警如何变成调查报告

Relythra 是模块化单体。API、Worker、可选的通知进程各自运行，共用 Go 领域逻辑和控制库。Web 读取 API，不直连数据库。示例业务使用另一套 PostgreSQL，业务断库不应导致控制面失去存活信号。

```mermaid
flowchart TD
  Deploy["CI/CD 回调或人工登记"] --> API
  Grafana["Grafana 签名告警"] --> API
  Web["工作台"] --> API
  API --> DB[("控制库 · PostgreSQL")]
  DB -->|有租约的任务| Worker
  Worker -->|固定模板只读查询| Sources["GitHub / Prometheus / Loki / Runtime"]
  Worker -->|可选的受限候选| Model["模型网关"]
  Worker -->|证据、报告、通知任务| DB
  DB --> Sender["各渠道独立通知进程"]
  Sender --> Bot["已配置的机器人"]
```

## 追踪一条调查

1. **确认实际部署。** 项目、服务、环境限定数据范围。DeploymentEvent 记录执行时间、版本及来源。Release 用于交叉核对，最新 Commit 或 GitHub Release 本身不能证明目标环境发生过发布。多个部署都落在告警窗口时保留全部候选，来源冲突也要保留。见 [ADR 0007](adr/0007-deployment-event-ingestion.md)。
2. **分清接收与调查。** [Grafana 接口](../internal/api/grafana_webhook.go)校验签名和重放。同一签名重放会被拒绝，独立签名的重复告警可以留下多条投递记录。匹配后从 Alert 追到 Incident 和 Investigation。归属不明时先映射，不能猜服务。接收请求只登记任务，外部采集由 Worker 异步执行。见 [ADR 0010](adr/0010-investigation-collection-dispatch.md)。
3. **按证据复查。** [Worker](../internal/worker/agent.go) 领取 PostgreSQL 任务，按授权映射执行固定模板，保存 Evidence、来源、观测窗口、完整度和调用记录。Runtime 复用指标与日志映射，GitHub 按部署的提交查变更。单条日志、一次重启或时间相邻都不足以证明发布致因。
4. **区分信号与正式结论。** [规则报告](../internal/diagnosissnapshot/report.go)剔除未满足最低证明义务的信号，最多保留三个候选。可选模型只能在受限输入上给建议，不能发起新查询或抬高证明等级。工作台的实时诊断可能与封存输入复算的历史报告不同。复查时记下调查 ID、报告 ID、证据 ID 和版本。见 [ADR 0014](adr/0014-rule-reports.md)、[ADR 0016](adr/0016-model-candidates.md) 和 [ADR 0017](adr/0017-workbench.md)。
5. **核对投递。** 启用渠道后从正式报告生成版本化摘要。飞书和企业微信各自读取专用密钥。查看通知状态不会重发，重试需要管理授权。告警恢复、诊断完成与消息送达分别核验。见 [ADR 0018](adr/0018-dual-channel-notifications.md)。

## 状态与失败

正常路径为 `RECEIVED → MATCHED → COLLECTING → HYPOTHESIZING → VERIFYING`，最终进入 `COMPLETED` 或 `INSUFFICIENT_EVIDENCE`。非终态也可能转为 `FAILED`。状态的含义见 [ADR 0015](adr/0015-agent-execution.md) 和 [ADR 0019](adr/0019-investigation-recovery.md)。

- 租约 60 秒，每 20 秒续租。单次调查最多 15 分钟、5 次领取、40 次只读工具调用和 100 条证据。丢失租约的执行者不能继续提交。
- 明确的暂态失败可以重试。预算允许时保留独立来源的数据和缺口。模型不可用时仍可能看到规则候选。报告的 `INCONCLUSIVE` 表示没有满足要求的候选，与任务失败、无正式报告分别处理。
- 取消会终止本次调查，重新调查使用新 ID。服务恢复由演示脚本或运维人员执行。诊断进程不会自动重启、回滚或修复业务。

## 信任边界

“只读”约束外部数据源。控制库需写入调查、审计和报告，管理操作需要令牌，机器人发送属于显式启用的外部写入。出站访问受主机、端口、DNS 解析、固定路径和超时限制。日志与 Diff 视为不可信数据，评测答案不得进入 Worker 或模型。调查深链不授予访问权限，禁止把未认证的工作台发布到公网。

v1 仅覆盖 Docker Compose。cAdvisor 的原始 cgroup 资源不能直接识别业务容器或证明 OOM。桌面 Docker 的宿主指标来自 Linux 虚拟机。Kubernetes 的工作负载身份、集群授权和事件关联留待 v2 另行设计。详见[威胁模型](security/threat-model.md)和[安全验收](security/acceptance.md)。
