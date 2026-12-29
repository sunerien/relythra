# ADR 0017 工作台的读取与人工登记边界

## 背景

Issue #20 需要让排查人员核对诊断步骤、来源、发布记录和候选证据。调用日志可能包含敏感参数，发布登记还可能影响后续调查中的版本归因。沿用 [ADR 0007](0007-deployment-event-ingestion.md)、[ADR 0015](0015-agent-execution.md) 和 [ADR 0016](0016-model-candidates.md)。

## 决策

- 详情按需读取工具历史，沿用调查 UUID 和五秒查询超时。数据库在同一快照读取调查、采集任务和 `agent-v1` 的四类工具。仅返回步骤、尝试次数、工具标识、时间、结果与归类错误。无法识别的错误归入 `other_failure`。对结果中的引用按调查连接不可变证据，支持多个工具复用同一条观测。只读接口仅适用于可信内网或单机，不构成租户隔离。
- 浏览器使用独立的读取状态。局部重试不重发管理请求。工具引用、报告和时间线共用证据详情与焦点返回逻辑。日志和 Diff 始终按文本展示。模型弃答保留规则排序，推理失败显示警告。报告导出只投影已知模型状态与原因。
- 管理操作仅在 HTTPS 或本机回环下开放，使用同源请求、单次 Bearer、禁止重定向和缓存。浏览器不保存令牌。连接测试只向已核对范围的映射 ID 发送带预期版本的空体请求，服务端继续控制出站地址、路径和审计。拒绝后不能退回无版本测试。
- 管理员通过 `POST /api/v1/deployment-events` 显式设置 `register_release=true`，只补录已结束的人工部署。沿用管理鉴权、访问审计、事件创建历史与幂等键。版本和外部部署标识仅允许以字母或数字开头的 1 至 128 位 ASCII 字母数字及 `._+-`，不接受自由元数据和来源地址。该模式只回传范围、标识、状态与一致性，不回显原始载荷。签名 Webhook 禁用此模式。既有不带该选项的调用继续遵循原状态机。
- 同一事务锁定有效项目和服务，按给定 UUID 新建 Release 或核对同范围同版本的既有记录。禁止覆盖版本或借幂等请求更改部署状态、实例数与时间。标识冲突返回 409，回滚本次新增的 Release。手工共同登记的 Release 以元数据 `origin=deployment_registration` 标识。来自同一份事实的版本和镜像不构成独立交叉验证，即使有摘要也标记 `UNVERIFIED`，修正记录时保留这一限制。来源冲突仍优先记录。只有 DeploymentEvent 才代表实际部署。
- 访问审计与浏览器响应可能晚于业务事务。连接断开、超时或审计响应失败时不保证登记未提交。先核对外部部署 ID 与 Release ID，不要换 ID 重试。

## 调查列表中的最近确认部署

`GET /api/v1/investigations` 在每条记录上增加 `latest_deployment`，保留 `deployment_candidate_count`。列表反映查询时点的部署登记。优先使用本次调查保存的候选 ID，即使集合为空也不回退。缺少选择记录的旧调查才读取关联 Incident 的候选。候选数沿用原始口径，包含尚未确认的记录。

版本和时间只来自同一项目、服务、环境中关联状态为 `MATCHED` 或 `AMBIGUOUS` 的 DeploymentEvent。要求登记一致、状态为 `SUCCEEDED`、来源核对为 `MATCHED`、无来源冲突且已有不晚于查询时刻的完成时间。失败、回滚、未完成或来源不一致的事件不能覆盖上一次成功记录。这里不推断当前运行版本，也不变更候选排序或历史报告。

| `state` | 工作台含义 |
| --- | --- |
| `confirmed` | 唯一最近完成事件。显示 UTC `finished_at` 和可读的 `version`。版本缺失或被脱敏时保留时间，提示版本未知，不取较早版本代替 |
| `tied` | 两个以上事件并列最近完成。只显示共同时间，不按 ID 猜测版本 |
| `missing` | 没有候选 |
| `unconfirmed` | 有候选，但缺少符合条件的部署事实或登记范围不一致 |
| `incomplete` | 匹配结果被截断，或旧调查超过 100 个关联。未选中事件可能完成更晚，不给出全局最近版本 |

版本展示限首字符为字母或数字的 1 至 256 位 ASCII 字母数字和 `._+-`，排除大小写不敏感的 `unknown`，沿用响应脱敏。无额外部署 ID、Commit、地址、来源文本或凭据。每页只用一条 SQL，先按稳定游标取一页及一个探测行，再从各自范围内取最近两条符合条件的事件判断并列。浏览器翻页不逐行读取详情。

在隔离 PostgreSQL 上执行 `go test -count=1 ./internal/api -run TestInvestigationList`，检查跨环境、冲突、并列、已保存选择与 1 条和 50 条两页的 SQL 次数。执行 `make web-check web-browser` 核对桌面与窄屏的键盘翻页、长版本、空状态和未知值。无需迁移。新工作台兼容没有该字段的旧服务端，回退任一端仍可读取候选数。

## 验证与回退

在隔离的 PostgreSQL 库中运行 `go test -count=1 ./internal/api -run TestWorkbench`，检查跨调查引用、未知错误、鉴权、非终态拒绝、幂等和事务回滚。运行 `make web-check web-browser`，用受控响应复核窄屏与键盘流程，测试不向真实目标发送令牌。

无数据库迁移。先部署 API，再部署 Web。回退时先还原 Web，停用新增登记入口。已有人工来源标识依赖新版 API 的一致性判断，保留该读取和写入保护，按需前滚修复。不要删除已登记的发布、部署或审计记录。

工作台的独立目录、公开映射配置入口和并发保护见 [ADR 0020](0020-workbench-configuration.md)。

## 服务调用登记

调查详情中的 `GET /api/v1/investigations/{id}/service-topology` 使用现有单管理员令牌，访问审计为 `tool.called`，对象为 `service_topology` 和调查 ID。接口不接受请求体或查询参数。服务端从调查、Incident、有效项目和服务确定环境和范围，并核对关联的告警。不匹配或已失效时返回 404。该管理员可在不同项目分别查询授权范围内的调查，系统没有按用户分配的项目权限。

单次查询返回 `investigation_id`、`project_id`、`service_id`、`environment` 及按 slug 排序的 `services`。成员仅包含调查服务、该范围已登记的调用方及其有效下游，字段为 `id`、`slug`、`complete` 和 `callee_ids`。服务数量超过 100 或登记调用超过 500 条时返回 422，禁止展示截断结果。已停用的被调用方不显示，相关调用仍计入上限。此图表示查询时的登记，不写入历史 Evidence，不作为实际请求、故障传播或根因的证据。

登记由获授权的数据库维护者按调用方在同一个事务中完成。先核对项目、环境和服务 UUID，明确下游全集，再登记。以下是空白演示范围的 psql 例子，三个变量使用已核对的 UUID。跨项目或缺少调用方登记的边受外键约束。已有登记请先核对原有集合，避免把部分导入当作完整清单。

```sql
BEGIN;
INSERT INTO service_dependency_sets (project_id, environment, caller_id)
VALUES (:'project_id', 'demo', :'orders_id'),
       (:'project_id', 'demo', :'inventory_id');
INSERT INTO service_dependencies (project_id, environment, caller_id, callee_id)
VALUES (:'project_id', 'demo', :'orders_id', :'inventory_id');
COMMIT;
```

此例中 orders 调用 inventory，inventory 已明确登记为空下游。未登记调用方或其下游已停用时，`complete=false`，仍展示已知的有效边。仅在调用方登记完整且没有已知出入边时显示无相连调用。工作台支持自环和多服务环路，选中服务之后仅在它自身处于环路中时提示。关闭面板或切换调查后须重新授权查询。

部署顺序为迁移 000019、API、工作台。升级不回填历史关系。回退先恢复旧工作台和 API，保留两张新增表，核对旧调查、时间线和映射可读。迁移回退只允许登记表为空，有任何登记都会拒绝执行。保留数据并前滚修复。

## 首次映射告警

首页“待映射告警”与“配置与发布”互斥，切换会清除本次表单。仅在 HTTPS 或本机回环下通过单次管理令牌查询[待映射队列](0008-grafana-alert-ingestion.md#待映射队列与首次确认)与[服务目录](0020-workbench-configuration.md#目录协议)。上报的服务与环境仅供核对，不预填。所选服务必须来自事件所属项目，环境变更后须再次确认。

队列不自动提交或重试。点击确认后锁定表单，成功回执中的告警、事件、服务、项目、环境和递增后的版本均须匹配，才能提供新调查链接。冲突、未知回执、超时或断开连接后先核对队列、调查列表和请求审计。不得降级调用旧的重映射接口。

使用隔离的 PostgreSQL 测试库运行 `go test -count=1 ./internal/api -run TestPendingAlert`，覆盖重投、恢复、权限、分页、并发确认与审计回滚。运行 `make web-check web-browser` 检查两种宽度的拒绝、重查、重复提交保护及成功导航。浏览器套件使用固定 HTTP 响应，数据库事务另由 API 测试验证。
