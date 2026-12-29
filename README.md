# Relythra

Relythra 帮助值班人员排查发布后的异常。它把实际部署与告警、代码变化、指标、日志和运行状态放在同一条时间线上，给出带证据引用的候选原因。它只读外部数据源，不操作生产服务。工作台限本机或可信内网使用。

[首次启动](#首次启动) · [架构和数据流](docs/architecture.md) · [三类故障演练](docs/verification.md) · [评测与发布证据](docs/verification.md#交付证据) · [安全边界](docs/security/acceptance.md)

## 首次启动

在专用开发机上安装 Git、Make、Bash、curl、OpenSSL、Python 3.11+ 和 Docker Compose v2（Linux 容器、BuildKit）。第一次运行要下载镜像和依赖。保持 13000、15432、18080、18081 空闲。请先确认 Docker 上没有同名的 `relythra-smoke` 项目或保留卷，脚本退出时会删除该项目及其卷。

```bash
git clone https://github.com/sunerien/relythra.git
cd relythra
RELYTHRA_POSTGRES_PASSWORD="$(openssl rand -hex 32)" make smoke
```

这条命令从空库启动 PostgreSQL、迁移、API、Worker 和 Web，不需要配置外部账号。脚本检查 `/health/live` 返回 `ok`、`/health/ready` 返回 `ready`，还会验证断库后的行为。看到 `Smoke checks passed` 并且命令成功退出即通过。此后端口会释放。

| 接下来想做什么 | 入口 |
| --- | --- |
| 留下服务并打开工作台 | [使用 Compose 启动](#使用-compose-启动)，按 [.env.example](.env.example) 准备两个独立密钥文件 |
| 观察真实告警和两路测试通知 | [空卷安全验收](#空卷安全验收)，切勿连接真实群 |
| 修改代码、运行测试 | [本地启动](#本地启动不使用-docker)和[本地检查](#本地检查) |
| 定位启动或演示失败 | [故障排查](#故障排查)和[按阶段定位](docs/verification.md#按阶段定位) |

## 工具链

| 组件 | 最低版本 |
| --- | --- |
| Go | 1.26.12 |
| Node.js | 24 |
| PostgreSQL | 17 |
| Docker Compose | v2（含 BuildKit，仅 Compose 方式需要） |

其他依赖由 `go.mod`、`web/package-lock.json` 和容器镜像固定。

## 空卷安全验收

在上面的克隆目录中执行。准备 Git、Make、Bash、Python 3.11+、OpenSSL 3、Node.js 24、Chrome 和支持 `!reset` 的 Docker Compose 2.24.4+（Linux 容器、BuildKit、cgroup v2）。首次运行需要下载公开镜像和依赖。使用当前分支的全新克隆，留空本机端口 23000、23001、23100、25432、28080、28081、28090、29090，并确保 Docker 的 192.0.2.0/28 测试网段可用。

```bash
export RELYTHRA_DEMO_ARTIFACT_DIR="$(mktemp -d)"
make security-acceptance
```

验收使用独立空卷、自动生成的临时凭据和本地 TLS 接收端，无需填写 `.env` 或提供真实机器人。脚本会自动触发告警、验证模型降级和双渠道投递、恢复服务并清除本轮卷。输出目录保留诊断和通知截图、请求 ID、证据及回执。复核步骤与剩余风险见[只读安全验收](docs/security/acceptance.md)。

## 本地启动（不使用 Docker）

本地已启动 PostgreSQL 时，可以从仓库根目录一次启动 API、Worker 和前端开发服务器：

```bash
RELYTHRA_DATASOURCE_ALLOWED_HOSTS=metrics.example.com \
RELYTHRA_DATASOURCE_ALLOWED_PORTS=9090 \
  ./scripts/dev.sh
```

脚本会检查本机依赖，按需创建 `relythra` 数据库，执行数据库迁移，安装缺失的前端依赖，并等待三个服务通过健康检查。`RELYTHRA_DATASOURCE_ALLOWED_HOSTS` 必须显式设置为目标 Prometheus 主机，端口默认为 `9090`。出站策略拒绝 loopback，因此 `localhost`、`127.0.0.1` 和 `::1` 不能用于数据源；请使用符合策略且可从本机访问的非 loopback Prometheus 地址。Worker 查询仍受 allowlist、固定模板和 SecretRef 限制。服务地址如下：

上面的 `metrics.example.com` 是文档示例，运行时请替换为实际可访问、且符合出站策略的 Prometheus 主机。

- Web：<http://127.0.0.1:5173>
- API readiness：<http://127.0.0.1:8080/health/ready>
- API 只读领域端点：`/api/v1/reports/{id}`、`/api/v1/evidence/{id}`、`/api/v1/investigations`、`/api/v1/investigations/{id}`、`/api/v1/investigations/{id}/evidence-summary`、`/api/v1/investigations/{id}/agent-activity`、`/api/v1/investigations/{id}/notification-status`、`/api/v1/investigations/{id}/timeline`、`/api/v1/investigations/{id}/diagnosis`、`/api/v1/investigations/{id}/diagnosis/replay`、`/api/v1/investigations/{id}/diagnosis/report`、`/api/v1/deployments/{id}`

Web 首页按开始时间从新到旧列出故障调查，每页 20 条。可组合筛选调查状态、Incident 严重度和服务标识（精确匹配，跨项目可能同名）。点击“查看详情”打开调查，返回列表时保留本次会话中的筛选和页码。列表加载失败时，仍可输入已有 Investigation UUID，或打开 `/?investigation=<uuid>`，可查看固定规则候选、定性置信等级、证据缺口及 UTC 时间线；时间线支持来源/完整度筛选和每页 50 条分页。点击候选的支持/反证引用或时间线项目，查看 Evidence 的查询、参数、观测摘要、完整度和原始来源。只有不带 userinfo 的绝对 HTTP(S) 引用可点击，其他引用保留为文本。

`GET /api/v1/investigations` 仅用于本机或受信单用户网络。此只读接口无需登录，即使不知道 UUID 也能逐页列出所有项目的调查，请勿暴露到公网。可选参数为 `status`、`severity`、`service`、`limit`（默认 20，范围 1–50）和 `before`。将响应中的 `next_before` 原样传给下一页的 `before`，按开始时间和 UUID 降序继续读取。最后一页省略游标。每页读取当前状态，翻页期间状态可能变化。未知、重复或无效参数返回 400。

列表只显示登记一致的服务与环境。耗时从调查开始算到结束或本次查询时间，时间倒置时显示未知。部署候选数优先取本次调查保存的选择，旧调查才使用 Incident 关联。置信度只取结果状态与调查一致的已保存正式 Report，缺少匹配报告时显示“暂无报告”。它与详情页的实时诊断、按留存输入复算的历史规则报告分别读取。

“最近确认部署 (UTC)”按候选中的成功完成时间显示版本和时间。只采用项目、服务、环境一致且来源已核对的部署事实。多个候选仍需核对归因，同一完成时间的并列事件只显示时间。版本未知、候选范围不完整、无可确认部署和无候选四种情况分别提示。长版本号可展开。部署时间只能帮助排查，不能证明故障原因。字段契约和回退方法见 [ADR 0017](docs/adr/0017-workbench.md#调查列表中的最近确认部署)。

顶部调查摘要展示项目、服务、环境、调查生命周期和可选关联告警（状态、级别、摘要、UTC 时间及来源）。摘要、诊断和时间线各自读取、独立失败与重试，切换调查隐藏旧数据。`GET /api/v1/investigations/{id}` 不接受查询参数；通过一个数据库语句读取当前登记状态，字段只包含展示所需信息，不返回 labels、annotations、Webhook payload、SecretRef 或数据源配置。`mapping_status` 只描述调查/Incident/告警的实体关联：`MATCHED` 表示服务与环境一致，`NEEDS_MAPPING` 表示缺失，`CONFLICT` 表示记录间不一致或服务不属于项目（隐藏服务与环境，返回 `mapping_conflict`）。无告警时 `alert=null` 并标记 `alert_not_linked`，不伪造告警。实体映射不证明数据源就绪；告警恢复不代表调查已结束或根因已确认。摘要是当前状态，Evidence 仍是独立的历史观测快照。尚无调查的告警可从[待映射告警](#待映射告警)进入。

### 待映射告警

告警已到达但调查列表中找不到时，回到首页点“待映射告警”。用管理令牌查询，按项目、告警名、UTC 开始时间和上报标签核对。选择“核对归属”，查询该项目的服务，手动选定目标服务、填写环境并确认。每次请求需要重新授权。服务尚未登记时，先到“配置与发布”补登记，再重新查询队列。

确认成功后从“打开新调查”进入调查页。未确认的事件不会排队采集。若告警已经恢复、被其他人处理或再次投递，重新查询后再决定。中断时先核对队列和调查列表，不要改用旧重映射接口重试。队列只包括已有项目且尚无调查的活动告警。未知项目仍由 Webhook 拒绝，既有调查按[恢复规则](docs/adr/0019-investigation-recovery.md)处理。

### 服务调用

在范围匹配的调查摘要中点“查看服务调用”，用管理令牌查询当前项目和环境已有的登记。箭头从调用方指向被调用方。点击上游或下游可以继续查看，选单还可以跳到没有相连调用的服务。工作台会标注当前服务所在的环路、未知或不完整的下游。切换服务不发请求，关闭后清除本次结果。

隔离的 `make demo-smoke` 登记并核对 `orders → inventory`。已有环境升级后默认无登记，工作台不会从主机、日志或告警猜测调用关系。登记方法、接口限制与回退见 [ADR 0017](docs/adr/0017-workbench.md#服务调用登记)。

### 配置与发布

在受信 HTTPS 或本机回环地址打开“配置与发布”，使用配置了管理令牌与出站允许名单的 API。

1. 查询或新建项目，再在项目内查询或新建服务。可修改显示名称。用于告警关联的标识在创建后固定。已有 UUID 时可点“直接输入 UUID”。
2. 填写环境标识并确认范围。展开“核对数据源映射”，查询当前映射。点“新增映射”，选择来源，填写公开根地址，勾选固定模板并提交。GitHub 另填仓库。Docker Compose 自动沿用项目、服务与环境，另填 `host_id` 和 `container_id`。不要在这些字段填写凭据。
3. 保存后可测试只读连接、修改配置或确认停用。发生冲突或超时请先重新查询，核对版本与实际结果。已有凭据引用和高级容器绑定由服务端保留，不能从工作台改绑凭据。操作边界见 [ADR 0020](docs/adr/0020-workbench-configuration.md)。

从已匹配的调查摘要仍可核对当前映射、测试连接或登记发布。

每项管理操作均需单独输入管理令牌。先核对范围与来源，再点“测试连接”并确认。页面只使用返回的映射 ID 与版本调用 `connection-test-at-version`，请求体为空。遇到版本冲突、映射删除或接口不兼容时需重新查询，绝不自动改测其他版本。连接正常只表示固定探测路径可读，不证明业务数据完整。

“登记发布记录”用于补录已结束的部署。为新版本生成 Release ID，或填写已登记的 Release ID 与完全一致的版本、Commit、镜像摘要。填写外部部署 ID、部署状态、实例数及 UTC 起止时间。请保留两个 ID，超时或中断后先核对原记录，若需重试应提交同一组事实。关闭页面只能取消浏览器等待，已提交的记录不会撤销。该操作不会发布软件或重写历史调查。没有独立版本依据时，回执提示缺少独立核验。详见 [ADR 0017](docs/adr/0017-workbench.md)。

### 追溯诊断

在“Agent 执行记录”展开工具调用，按发生顺序核对当前步骤、任务领取次数、最近异常和各次调用的结果。点击观测来源与完整度按钮打开相应证据，再用“返回引用处”返回。运行中可刷新调查，某次读取失败可局部重试。没有工具记录可能表示任务尚未开始或历史调查没有这类审计，不能据此判定诊断成功。

展开后还会显示完整证据条数和已保存的证据总数。该比例不代表调查成功率。暂时性查询失败会保留缺口，其他独立来源继续采集。第五次领取仍遇到暂时性查询失败时，在剩余预算内用已保存证据生成报告。历史规则报告会提示采集缺口、多个部署候选和发布来源冲突，查看时间线可以逐条核对。

管理员可在本机或 HTTPS 工作台展开“Agent 执行记录”，选择可用操作并输入管理令牌确认。

- **取消调查**会停止后续采集，记录为失败及已取消。已采集证据保留，已发出的请求可能仍在完成。
- **重新调查**会创建独立调查并重新匹配部署，保留原报告和证据。只有同一事件的最新调查可以重试。事件须仍在处理，告警仍在触发，项目和服务有效，且服务与环境归属一致。
- 调查失败或证据不足时可以重试。若调查显示“已完成”，但正式报告是 `INCONCLUSIVE` 且没有合格候选，也可以手动重试。例如，只观察到容器重启时，采集可能已经完成，重启原因仍待核实。已完成的调查若有明确候选或没有正式报告，不会提供重试入口。
- 工作台只在服务端返回 `control=retry` 时显示“重新调查”。新报告会按当前配置发送通知。只需重发通知时使用“正式报告通知”。
- 收到冲突或网络中断时先刷新调查和列表，核对是否已创建新记录。不要反复提交。

`GET /api/v1/investigations/{id}/agent-activity` 返回 `version`、可选 `control`、`evidence_complete`、`evidence_total` 及可选 `failure_kind`。使用管理 Bearer 令牌向 `POST /api/v1/investigations/{id}/control` 提交当前动作和版本，如 `{"action":"cancel","version":3}`。取消返回 200，`retry` 排队返回 202 和新调查 ID。409 表示状态、版本或适用条件已变化。详见 [ADR 0019](docs/adr/0019-investigation-recovery.md)。

`GET /api/v1/investigations/{id}/agent-activity` 沿用内网单用户读取边界，只接受调查 UUID，不接受查询参数。单次快照最多返回 40 次登记调用。未知调查返回 404。数据不包含工具参数、原始错误、完整模型请求或响应。历史规则报告显示模型弃答或降级原因，导出只保留受控状态与原因，不导出模型候选原文。读取通知状态不会触发投递。

当调查摘要中的实体映射为 `MATCHED` 时，可以展开“核对数据源映射”。使用可信设备和受信的 HTTPS 站点或本机回环地址，输入单管理员令牌并选择“查询当前映射”。工作台按本次调查的项目 ID、服务 ID 和环境查询活动映射，列出来源、版本、模板数量、凭据引用登记状态及未登记来源。查询不会验证凭据或连接，也不能用当前配置推断历史采集时的配置。

如果已登记 Runtime 映射，工作台会用同一次查询的结果核对 Docker Compose 标签。缺失或留空的 `project`、`service`、`env`、`host_id`、`container_id` 会按名称列出，额外标签只提示不支持。页面不展示标签值。标签填齐仅表示这五项均非空，不保证取值正确、容器已匹配或采集就绪。Kubernetes 映射会提示当前版本不支持诊断。如果标签格式异常，仍可查看其他映射。

令牌仅用于此次同源管理请求，提交时清空输入框。关闭面板或刷新调查会取消未完成的读取并清除面板结果，重试需重新输入。工作台不将令牌写入 URL、浏览器存储或报告。管理请求沿用服务端访问审计。请勿保存令牌或分享网络记录，浏览器开发者工具可以查看请求头和响应中的公开配置。调查摘要中的核对入口不会创建或修改映射。

调查进行时，可在调查 ID 旁点击“刷新调查”。摘要按服务端返回的状态显示当前阶段。刷新会重新读取摘要、部署候选、实时诊断、证据来源概览、时间线和已打开的历史规则报告，保留筛选、页码及正在查看的证据快照。各区段独立返回，失败时可单独重试。刷新只读取已保存的数据，不会触发采集或重新执行调查。

调查详情默认显示“实时诊断”。切换到“历史规则报告”后，工作台才会按调查完成时的输入复算。报告最多展示 3 条候选，展开“证明项”可核对评级依据与缺口。点击支持证据、反证或证明项中的 `E01` 等编号，可直接打开对应的 Evidence 详情。编号只在本份报告内有效。下方时间线的筛选条件不影响报告，补采后两者的证据数量可能不同。

从候选、部署快照、报告或时间线打开证据后，在“Evidence 详情”标题处按 Tab，再按 Enter，即可返回刚才的引用按钮。详情读取中或读取失败时也能返回。若原入口已因刷新、筛选、切换视图或折叠证明项而不可用，焦点回到“证据时间线”标题。返回会保留已打开的证据和当前筛选。

新版 Worker 生成的报告会显示报告 ID。历史时间线上的“映射”标记指 Runtime 映射，来源名称旁的版本指采集该条证据时使用的数据源映射。两者可以不同。

新报告会在摘要和 `recovery_gaps` 中说明部署上下文，适用于有候选和证据不足两种结果。导出的 JSON 保留这些信息。

| 缺口码 | 含义和核对方法 |
| --- | --- |
| `no_deployment` | 封存的时间线中没有部署记录。请核对该服务和调查时段的发布历史。慢 SQL 等有证据支持的症状仍可保留，不能据此推断发生过发布。 |
| `deployment_comparison_incomplete` | GitHub 核验有失败或遗漏，按“逐项核验”的原因检查剩余部署，不能将故障唯一归因于某次发布。 |
| `multiple_deployments` | 有多个部署候选。按部署逐一比对时间、版本和受影响实例。同一部署的修订只计一次。 |
| `deployment_unavailable` | 证据超过快照上限，或已有部署证据均不可用。请先核对完整时间线或补齐发布记录。 |

只有一个完整且来源一致的部署时，不会因部署数量提示缺口。单条部署也不能独自证明故障由发布触发。历史报告沿用封存时的说明。

“导出 JSON”仅下载当前报告经过校验的字段，包含证据 ID、证明项、观测时间和版本信息，不包含原始查询、日志或证据详情。导出文件可能含内部实体标识，请按调查资料保管。调查尚未留存输入或规则版本不兼容时，工作台单独提示原因，不使用实时结果代替历史报告。

在诊断下方展开“正式报告通知”，可查看飞书、企业微信已有的通知记录。每个渠道只展示最高消息版本中尝试次数最大的一条，显示发送状态、版本、尝试序号和记录更新时间（UTC）。已发送不代表已读。页面区分暂无匹配的正式报告、报告尚无通知记录和读取失败。历史规则报告由留存输入复算，无法用它推断通知状态。

通知区默认收起。展开后可单独刷新或重试读取，也会随“刷新调查”更新。刷新只读取状态。最新一次投递失败且允许重试时，可在本机或 HTTPS 工作台选择对应渠道，输入管理令牌并点击“确认重发”。

`GET /api/v1/investigations/{id}/notification-status` 仅用于本机或可信单用户网络，无需登录。只接受有效调查 UUID，不接受查询参数。未知调查返回 404。响应包含 `investigation_id`、`has_matching_report` 和 `channels`。与列表一致，仅匹配结果状态与调查一致的已保存报告。没有匹配报告时返回 `false` 和空数组，有报告但无记录时返回 `true` 和空数组。渠道记录默认只含 `channel`、`message_version`、`attempt`、`status` 和 `updated_at`，不返回接收目标、消息、错误详情或幂等键。新投递失败时可额外返回固定原因码 `failure`，例如 `timeout`。允许重试的失败记录另含 `can_retry: true`。

管理员用 Bearer 令牌向 `POST /api/v1/investigations/{id}/notification-status/retry` 提交刚读取的渠道、版本和尝试序号，例如 `{"channel":"FEISHU","message_version":1,"attempt":3}`。企业微信使用 `WECHAT_WORK`。202 表示已排队，409 表示记录已变化或不可重试，请刷新核对。无法通过请求指定接收群或修改内容。

在调查摘要下方，“部署候选”按时间线顺序展示本次调查留存的部署快照，每页 5 份。页面显示部署版本、环境、Commit 前缀、部署状态、UTC 起止时间、事件版本与证据完整度。来源冲突时标出与 Release 不一致的字段。点击“查看部署证据”可核对完整事件 ID、Commit、采集时间和原始来源。

“逐项核验”按部署 ID 显示 GitHub 核验结果。每轮最多检查 4 个部署。只有工具成功且证据完整、部署 ID 和提交都吻合，才显示“已核验”。某项失败或未检查时，请根据原因补查发布记录。匹配时超出 100 个上限的部署仅计入未检查总数。核验用于检查代码证据，不能单凭核验成功认定故障原因。

请求观测时段从告警前 5 分钟延续至恢复后 5 分钟。告警未恢复时结束时间待定。实际观测时段截至采集时刻和恢复后 5 分钟中较早的时刻，最长 6 小时。它和部署匹配窗口用途不同。不同来源还可能进一步裁剪时段，实际返回数据以证据快照为准。

时间线和实时诊断返回当前的 `deployment_coverage`。历史规则报告和 JSON 导出保留调查完成时的核验结果。调查因预算耗尽而失败时，可在时间线查看已记录的进度。旧报告缺少该字段时，核验范围未知。升级前先执行迁移 `000018`，详见 [ADR 0015](docs/adr/0015-agent-execution.md)。

该区域独立读取 `GET /api/v1/investigations/{id}/timeline?source_type=DEPLOYMENT&limit=5&offset=0`，不随下方时间线筛选变化。同一部署可能有多份快照，快照数与关联部署数可能不同。快照只反映采集时的状态，时间重叠不能证明因果。没有快照时仍需核查部署记录。旧版摘要无法解析时可按 Evidence ID 查看原始证据。

在时间线选择 Loki 或 GitHub 证据，可直接阅读已保存的脱敏文本。日志按快照原有顺序显示 UTC 时间，可展开每行的标签，或按正文筛选（忽略大小写，按字面匹配）。筛选只作用于已存日志。页面分别提示查询无结果、采集缺口、还有后续页、时间偏差及单行截断。

GitHub 证据可在提交 Diff 和文件补丁之间切换。文件增删数来自快照，可能包含未完整保留的改动。没有补丁时仍可检查提交 Diff。超过 500 行的文本保留全部已存内容，关闭逐行着色。预览不执行 HTML、脚本或文本中的指令，不请求外部数据。遇到无法识别的摘要，可继续查看下方 JSON 和原始来源。

诊断、时间线与 Evidence 详情独立加载和重试，单次请求最多等待 15 秒；页面筛选不改变诊断输入。各区域是分别读取的快照，不能当作同一时刻的原子结果。空时间线或 `INCONCLUSIVE` 都不代表服务健康。Worker 自动采集的 Prometheus、Loki 与已授权 Runtime Evidence 可在时间线查看；Prometheus Evidence 和 Runtime 宿主机指标可查看趋势。没有真实记录时不展示模拟结果。Vite 与 Compose 的 Web 入口转发 `/api/` 到 API，沿用本地/受信网络访问边界，不增加生产认证能力，也不需要在浏览器保存管理 Token。

在时间线选择宿主机 CPU 使用量（`cores`，核数）、可用内存（`bytes`，字节）或一分钟负载（`load_average`），可查看该份 Runtime 证据的趋势。从“查询参数”点击“查看指标趋势”，或在图表点击“核对查询参数”，可在同一证据内双向定位。展开“查看序列数据”可核对样本数和首末值。观测编号按当前摘要的 `measurements` 数组顺序排列，不能用来跨快照匹配实例。

横轴采用 Prometheus 查询求值时间（UTC），不表示抓取时间。只有时间差等于已记录步长的相邻样本才连线。缺测处留空，未记录步长时只显示点。每份宿主机快照最多绘制 10 条序列，每条最多 1000 个样本。没有样本、超限、宿主机归属冲突或出现重复时间等情况时，仍可核对下方 JSON。图表保留原始值和完整度，不改变诊断结果。

在时间线选择 Runtime 的容器 CPU、内存、OOM 估算或启动时间证据，可以查看“运行时拓扑”。页面展示该快照的查询服务、环境、宿主机、映射版本，以及显式映射容器的匿名 ID 和当前指标样本数。未映射的 cgroup 仅显示记录数。映射不表示容器在线，样本数也不表示事件次数。归属冲突、重复 ID 或无法识别的快照仍可查看下方 JSON。

点击“筛选容器”，时间线按 `source_type=RUNTIME`、宿主机 `entity_id` 和 `container_id` 查询本次调查中的测量记录，清空完整度并回到第一页。当前证据保持打开。结果可能跨映射版本，同一份证据仍会保留其他容器的观测。仅有事件而没有对应测量项的记录不匹配。切换完整度、翻页和刷新调查时保留容器条件。点击“清除容器筛选”保留来源和完整度，切换来源或选择概览数字也会清除容器条件。

“证据来源概览”按来源汇总整条调查的已存证据，覆盖时间线所有分页。点击非零数量会应用来源和完整度筛选，回到时间线第一页并保留当前打开的证据。概览可以单独刷新或重试。概览和时间线分开读取，采集进行时计数可能暂时不同。

`GET /api/v1/investigations/{id}/evidence-summary` 仅接受 GET 和有效调查 UUID，不接受查询参数。沿用本机或受信单用户网络的只读访问边界。数据库在一条语句中按来源统计，查询超时为 5 秒。响应包含 `investigation_id` 和按 `source_type` 排序的 `sources` 数组，只列出有记录的来源。不存在的调查返回 404，已有调查尚无证据时返回空数组。

时间线上，Prometheus、Loki、GitHub 和 Runtime 的采集缺口会显示失败原因。打开证据可查看失败码和核对建议。例如，Loki 查询超时会提示检查时间窗和数据源响应时间，成功返回空日志则显示“此查询没有返回日志”。两者都可能标为 `MISSING`。未知失败码或模板信息冲突时，页面保留原始摘要并提示核对。建议仅针对采集当时的记录，查看详情不会重试采集。

每行的 `complete`、`partial`、`missing` 和 `expired` 分别统计对应完整度的证据条数。`collection_gaps` 只统计 `MISSING` 中明确标记为 `kind=collection_gap` 的记录，不能重复相加。例如一次 Loki 查询返回空结果和一次超时可对应两条缺失记录，其中只有一条采集缺口。这些计数不能用于推断当前数据源健康状态或采集任务的成功率。

`GET /api/v1/investigations/{id}/timeline` 返回该 Investigation 已持久化的 Evidence，支持 `source_type`、`entity_id`、`container_id`、`completeness`、`stance`、`limit` 和 `offset`。`container_id` 按不透明 ID 精确匹配运行时 Evidence `value_summary.measurements` 中 `entity_type=CONTAINER` 的测量项，最多 256 字节；该过滤器不改变顶层 `entity_id` 的筛选语义。`stance=SUPPORTS` 或 `stance=CONTRADICTS` 筛选与该调查中任意假设存在对应立场关联的证据；多次关联仅返回一次，当前不支持指定假设筛选。每个时间线项的 `relations` 返回所有关联假设 ID 与立场，包括筛选条件相反的关系；无关系时为空数组。关联本身不代表根因已确定。完整度包括 `COMPLETE`、`PARTIAL`、`MISSING` 和 `EXPIRED`；Evidence 会分别保留 UTC 事件区间、来源原始时间/时区和采集时间，无法追溯的历史记录 `collected_at` 为空；新采集记录还保存经过脱敏的查询文本、参数快照与来源引用。默认 `limit=50`，最大 `100`，`offset` 最大 `10000`；按事件开始/结束时间及来源、实体、内容摘要和 ID 稳定排序，计数与当前页在同一只读数据库快照中读取。不存在的 Investigation 返回 `404`，存在但没有匹配证据时返回空 `items`。此端点不合成尚未持久化的查询失败或缺口。

时间线支持 `source_type=GRAFANA`。后端提供 `PersistGrafanaAlertEvidence`，将数据库中与调查所属事件关联的规范告警保存为不可变、脱敏的证据快照；持续触发的告警以触发时间为点事件，恢复后追加结束时间已知的区间快照，同一告警的状态快照共享独立性分组。未映射、缺来源引用或恢复时间未知时标记为 `PARTIAL`。接收告警会保存 Grafana Alert/Incident Evidence 与部署候选快照；Worker 自动调用已映射的 Prometheus、Loki 固定模板；配置完整 Runtime 映射及同作用域底层模板授权后，也自动持久化 8 类 Runtime Evidence。GitHub 映射授权完整模板包并关联部署候选后，Worker 只读采集 Commit、PR、Diff 与依赖文件并写入 GitHub Evidence；无候选和失败情况以结构化 Evidence 缺口呈现。演示 Compose 已配置 Grafana 原生 HMAC Webhook，并在隔离 smoke 中验证真实告警送达；它不代表完整故障诊断链已接通。部署该能力前先执行迁移 `000009`；存在 `GRAFANA` 历史证据时，该迁移拒绝降级以保留数据，回滚应用可以保留扩展后的数据库约束。

`GET /api/v1/investigations/{id}/diagnosis` 对已入库 Evidence 即时执行 v0 固定规则，当前规则集版本为 `v0.57.0`，返回规则集版本、候选实体类型与 ID、支持/反证 Evidence ID、缺口，以及 `evidence_total`、`evidence_limit=100`、`evidence_truncated`。接口不接受查询参数，不触发外部采集或写入假设/报告；一次读取同一数据库快照中的完整时间线，超过 100 条时返回 `INCONCLUSIVE`、空候选与 `complete_evidence_snapshot` 缺口，避免用截断子集下结论。当前规则包括同服务、重叠时间窗内的数据库耗时样本与慢查询模板日志关联，服务级容器内存模板中单个容器同一 Prometheus 序列至少三个严格递增样本形成的增长信号，以及显式 Runtime 映射容器的实例级内存增长与已映射 peer 趋势对照；peer 对照只说明观测窗内是否出现递增趋势，不代表 peer 健康，缺少完整的同一时间窗采样或无法核实双向映射时标记不可比较。该 Runtime 候选按证明义务确定置信等级，并保留内存泄漏因果未证实、peer 健康状态未建立的缺口。固定配置错误 Loki 模板在服务时间窗内命中日志形成的配置错误信号，同一宿主机连续三个采样点上 CPU 与负载同步递增且可用内存递减的资源压力信号，以及明确映射容器的原始启动时间样本显示 incarnation 更新（报告启动时刻晚于前一评估且不晚于当前评估）、同容器 Loki 生命周期日志在两份 Evidence 时间窗交集内且与报告启动时刻相差不超过五分钟时产生的低置信重启信号；该规则不依赖采集器无法唯一判定时留空的 `StartTime`/`InstanceID`。宿主机与容器规则以已持久化的 `RUNTIME` Evidence 为基础，按证明项核对已有的部署、就绪和流量证据，不发起查询。重启候选标记为 `CONTAINER`、置信等级固定 `LOW`，并保留生命周期日志未经核验、独立重启佐证缺失和重启原因未明的缺口；不表示 Docker 已确认重启，也不说明影响、OOM 或发布因果。数据库候选只说明慢查询日志与同类操作的延迟指标相互印证，不能证明具体 SQL 或发布导致故障；内存候选不证明内存泄漏、OOM、重启或根因；配置错误候选不证明日志信号导致告警或服务故障；宿主机候选不证明机器故障、资源耗尽、OOM、应用受影响或发布因果。内存、配置错误和宿主机压力候选由版本化证明引擎给出定性等级，容器重启候选固定为 `LOW`；数据库 `COMPLETE` 配对为 `MEDIUM`，只有 `PARTIAL` 配对时为 `LOW`。`MISSING`、`EXPIRED` 不作为支持证据。没有足够证据时为 `INCONCLUSIVE`；不存在的调查返回 `404`，损坏的规则输入返回通用 `500`。该端点沿用现有只读 API 的本地/受信网络边界。

从 `v0.57.0` 起，正式报告可以在已有候选上提出更具体的假设。无效的超时值需要同键配置变更和同版本的重复错误。查询计划退化需要可核对的查询条件变更、匹配的慢查询指纹以及服务和数据库延迟同步上升。内存滞留需要同一映射容器在启动时间变化前连续增长、变化后回落到基线。报告同时列出引用和下一步核查建议，原有置信等级不因措辞更具体而提高。证据不足时保留通用描述或弃答。详见 [ADR 0014](docs/adr/0014-rule-reports.md) 和[固定集对照](test/evaluation/README.md)。

从 `v0.56.0` 起，可以在同一服务和环境的 Prometheus 与 Loki 映射中分别授权 `prometheus.host.disk_capacity.v1` 和 `loki.host.disk_writes.v1`。两者默认关闭，只读外部采集器提供的 `app-data` 容量和写失败事件。最近三个采样点的可用字节数均不超过总容量的 1%，且本服务和另一服务的不同实例在同一宿主机、同一挂载点、同一时间段报告 ENOSPC 时，才会生成 `HOST_DISK_CAPACITY_PRESSURE` 候选。采集契约、权限和复现命令见 [ADR 0005](docs/adr/0005-demo-observability.md#限定挂载点的磁盘观测)。现有 Compose 环境无需增加挂载。

从 `v0.55.0` 起，如果同一服务的 Prometheus 或 Loki 查询失败，且失败窗口与候选的支持性遥测重叠，原本可达 `HIGH` 的候选最高为 `MEDIUM`。报告的 `proof.reasons` 会标记 `source_query_failed`，候选缺口和解释中列出失败的查询模板。正常空结果、其他服务或不相交窗口的失败不会触发这条规则。模型排序不能提高规则给出的等级。已封存的 `v0.54.0` 报告继续按原版本复算。

从 `v0.54.0` 起，可用以下字段核对一次诊断的版本和输入，即使没有候选也会返回。

| 字段 | 核对方式 |
| --- | --- |
| `rule_set_version`、`threshold_version` | 阈值编译在规则代码内，两个版本同步发布。查找历史阈值时应使用对应提交的代码。 |
| `proof_policy_version` | 对照候选的 `proof.policy_version`。当前策略为 `v1.17.0`。 |
| `input_evidence` | 按 `evidence_id` 升序列出完整输入，包括部分、缺失、过期和未参与证明的记录。判断支持和反证时仍看候选各自的引用。 |
| `input_evidence[].runtime_mapping_version` | 仅当 `RUNTIME` 来源的 `HOST` 证据在采集时记录了正整数映射版本才返回。同次调查可包含多个版本。未记录的版本不从当前配置推断。 |
| `input_evidence[].source_mapping_type`、`source_mapping_version` | 新采集的 Prometheus、Loki 和 GitHub 查询证据携带来源和版本。Runtime 主机证据还可记录底层 Prometheus 或 Loki 版本。未记录时同时省略，版本号本身无法唯一标识映射。 |

`evidence_truncated=true` 时，API 和 Worker 都跳过分析，输入清单为空，不能据此推断调查没有证据。[演示验收报告](docs/demo.md#成功验收报告)会核对时间线和诊断清单。该端点反映本次请求所用的代码和输入，不保存 Worker 当时的诊断结果，也不替换历史 Report。

从迁移 `000013` 起，新版 Worker 在调查进入 `COMPLETED` 或 `INSUFFICIENT_EVIDENCE` 时，将本次诊断的登记范围、规则与策略版本、输入清单和截断状态写入采集任务的 `diagnosis_snapshot`。后来补采的证据不会改变这份清单。旧任务的 `NULL` 表示没有留存记录，不能当作空输入。升级时先执行迁移，再更新 Worker 和 API。已有清单时保留该列并回退程序，详见 [ADR 0013](docs/adr/0013-collection-diagnosis-inputs.md)。

`GET /api/v1/investigations/{id}/diagnosis/replay` 按 Worker 完成调查时的清单复算，不接受查询参数。返回字段与实时诊断相同。复算使用留存的项目、服务和环境，只读取清单中属于该调查的证据，按原时间线顺序执行规则。响应不包含原始清单、登记配置或查询正文。若任务完成后证据从 2 条增加到 101 条，实时接口将报告截断，复算仍只分析原来的 2 条。若完成时已经截断，复算保留当时的总数、空输入与 `INCONCLUSIVE`。

| 复查情形 | 接口行为 |
| --- | --- |
| 调查不存在、尚未保存清单或旧任务没有清单 | `404 not_found`，不回退到实时诊断 |
| 规则集、阈值或证明策略版本与当前程序不符 | `409 diagnosis_version_unavailable`，不自动加载旧代码 |
| 清单损坏、证据缺失，或复算的输入引用、映射版本或状态与记录不符 | `500 internal_error`，不返回部分结果 |

从迁移 `000014` 起，新版 Worker 把排名报告、生成审计、输入清单和调查终态放在同一事务内提交。首位候选决定正式报告的置信等级，无合格候选时为 `INCONCLUSIVE`。调查即使因发现信号进入 `COMPLETED`，也可能没有合格的根因假设。默认不投递通知，启用后仅为新保存的正式报告排队。

复算会逐字段核对保存的排名报告，发现差异返回 `500 internal_error`。这项比较覆盖前三名、证明、引用、缺口、计数与时间线，不验证所有原始信号的历史正文或 JSON 字节排列。仅留存清单的旧调查仍检查输入与分析状态，无法比较历史报告内容。

**历史规则报告**。`GET /api/v1/investigations/{id}/diagnosis/report` 在复算通过后返回留存的报告，并附上 `report_id`。仅有旧清单时按需生成，不返回报告 ID。沿用复算接口的输入限制和错误码，不触发采集、写库或通知。

用上述报告 ID 请求 `GET /api/v1/reports/{id}`，可以直接查看正式 Report 的 `rule_report` 及其证据。这条读取路径无需运行原版本规则。对新报告，补采证据不会进入关联列表，部署详情只查清单内有部署证据引用的候选。旧正式报告没有 `rule_report`，保留原有读取范围。

| 复查内容 | 报告字段 |
| --- | --- |
| 原始信号和报告结论 | `analysis_status` 和 `signal_total` 来自复算。`eligible_total` 是通过证明评估且评级为 `HIGH`、`MEDIUM` 或 `LOW` 的候选数。没有可列出的候选时，`status` 为 `INCONCLUSIVE`，`candidates` 为空。`summary` 区分空输入、超限跳过和证明不足。 |
| 候选与依据 | `candidates` 最多列出 3 条假设，按置信等级从高到低排序。同级按故障类型、实体类型、实体 ID、规则 ID 和支持证据 ID 列表升序排列。`proof` 保留证明项、支持与反证引用、独立来源及评级解释。`review` 是固定的人工复查建议。 |
| 症状、实体与机制 | 完整 Grafana 告警作为症状单列。`entity_type` 和 `entity_id` 标识候选实体，`mechanism` 描述可能的故障机制。新版报告在每个候选的 `hypothesis` 中分别列出实体、机制、影响范围和关联变更的证据 ID。 |
| 影响范围 | `hypothesis.affected_scope` 区分单个容器的异常、多个实例同期异常和服务整体延迟升高。服务级 P95 升高不能证明每个实例都受影响。证据不足时返回 `unknown`。 |
| 可能关联的变更 | `hypothesis.trigger_change` 记录与慢查询指纹或报错配置键匹配的已部署变更，引用相关证据和部署 ID。仅有时间接近、关联 diff 或存在反证时返回 `unknown`。候选原有的 `trigger_change` 仍保留给已证实的因果关系。 |
| 缺口与排除原因 | `missing_requirements` 保留分析缺口。各候选也保留自身缺口。`excluded_reasons` 汇总未评级信号和无法下结论的原因。例如只有重启信号且没有对应证明策略时，复算能发现信号，报告仍会返回 `INCONCLUSIVE`。查看全部原始信号可使用 `/diagnosis/replay`。 |
| 时间线与版本 | `timeline` 按原时间线顺序列出证据 ID、来源、UTC 观测区间和完整度。按 `evidence_id` 查找 `input_evidence` 中的 Runtime 和来源映射版本，再用 `GET /api/v1/evidence/{id}` 读取详情。`report_version=v1` 标识报告格式和排序，独立于规则集、阈值与证明策略版本。 |

工作台和 JSON 导出保留相同的引用。新报告带有 `hypothesis_version=v1`，历史报告缺少该标记时保持原有字段。[候选字段、升级顺序和回退检查](docs/adr/0014-rule-reports.md#候选的证据与影响范围)

离线复查时，在仓库根目录执行 `go run ./cmd/relythra-replay "$report_dir" slow-sql`。`report_dir` 指向包含 `report.json` 的单轮验收目录，Runtime 场景使用 `runtime`。命令读取版本 2 的演示产物，用本地规则重算并逐字段核对保存的诊断结果。[离线重算步骤与限制](docs/demo.md#离线重算诊断)

从规则集 `v0.38.0` 起，宿主机压力候选 `HOST_RESOURCE_PRESSURE_SIGNAL` 会返回 `host_pressure_window`。其中 `start`、`middle`、`end` 是三条曲线共同命中的 UTC 求值时刻，可用 `support_evidence_ids` 逐条回查。

- 三项指标须属于同一宿主机、采集实例和 Runtime 映射范围。每项都须在这三个连续、等间隔的采样点上满足趋势，且与声明的步长和查询起点对齐。重复时间、缺值和时钟偏差不能用于匹配。旧记录未声明步长时按相邻样本判断，未记录采集实例的历史观测只能与同样未记录实例的历史观测匹配。
- 例如 CPU 和负载在 10:00、10:02、10:04 上升，可用内存只在 10:04、10:06、10:08 下降，即使查询窗口相同也不会生成该候选。若三个趋势都落在重叠窗口内，却没有同一实例上的共同三点，`missing_requirements` 会包含 `aligned_host_resource_samples`。
- 多组证据可用时优先采用完整记录更多的一组，同分按 CPU、可用内存、负载的证据 ID 依次排序。同组有多次命中时展示最早一次。三条曲线仍只算一个 Prometheus 来源，候选保持 `LOW`，无法仅凭趋势判定资源耗尽或发布因果。

从规则集 `v0.39.0` 起，宿主机压力候选还会检查同一服务下显式映射容器的内存增长和后续 OOM 估算。匹配时，`matching_runtime_event` 为 `satisfied`，`proof.reasons` 包含 `host_pressure_followed_by_oom_window`。可通过 `host_oom_windows[]` 查看每个匹配容器的匿名 `container_id` 和 UTC 区间 `(start_exclusive, end_inclusive]`。

- 三项宿主机指标须通过抓取时效核验。容器内存、启动时间和 OOM 指标须与选中的宿主机压力证据同属调查登记的服务、环境、宿主机和映射版本，窗口和步长一致。每项快照唯一、测量可追溯、网格完整。容器三项完整度须一致，部分采集沿用内存时序的缺口限制。容器实例标识须一致且无歧义，启动时间在观测期内保持不变。
- 容器内存须在 `host_pressure_window` 的三个时刻严格递增。这三个点必须是五分钟 OOM 估算窗口左边界及之前最近的三个采样点。例如两分钟采样时，10:00、10:02、10:04 同步增长，10:10 的正估算覆盖 (10:05, 10:10]，可以关联。10:08 的正估算覆盖 (10:03, 10:08]，与增长区间重叠，不能关联。
- 每个容器只列首个匹配窗口，按容器 ID 排序。事件证明引用三条宿主机和三条容器指标，基础压力证明仍仅引用宿主机指标。六条指标合计一个 Prometheus 来源，置信等级仍为 `LOW`。无法匹配时事件证明为 `missing`，省略 `host_oom_windows`。正估算不能确定事件次数、发生时刻、业务影响或根因。

从规则集 `v0.40.0` 起，命中上述 OOM 估算后，宿主机压力候选会对照同组实例的依赖就绪探测。就绪查询覆盖整个服务，按候选宿主机的 `host_id` 筛选后再校验采样完整性、唯一性和实例数。要求同一宿主机上 2 至 16 个显式映射容器在三项容器快照中相互列为同组，实例稳定，且与完整的就绪序列逐一绑定。所有实例从观测开始到估算窗口左边界（含）都须就绪。

- 窗口内只有唯一命中估算的容器出现未就绪，其他实例在整个观测期都就绪时，`affected_scope_confirmed` 为 `satisfied`。健康对照还要求其他实例在整个观测期内存均未增长、OOM 估算均无正值，且满足下方的时效与发布标签条件。
- 窗口内任一采样点全组同时未就绪时，`affected_scope_confirmed` 为 `contradicted`，即使此前只有目标探测失败。仅就绪证据列为反证，原六条指标仍支持压力与 OOM 估算的关联。
- `host_readiness_comparison` 返回判定所用的首个 UTC 采样时刻 `sampled_at`、按匿名 ID 排序的 `not_ready_container_ids` 和 `ready_container_ids`，以及 `readiness_evidence_id`。缺少绑定、采样不完整或无法区分影响范围时省略该字段，范围判断为 `missing`。结论仅描述已映射实例的探测结果，无法确认实际请求失败或因果关系。就绪和运行时指标仍合计一个 Prometheus 来源，仅有这些指标时置信等级为 `LOW`。

从规则集 `v0.45.0` 起，宿主机就绪对照会标明[原始抓取时间检查](docs/demo.md#查看依赖就绪状态)。新采集的完整就绪区间查询要求就绪值、探测完成时间和实例信息的原始样本时间相同，探测不晚于抓取，两者距求值时刻都不足 15 秒。通过检查的对照会返回 `host_readiness_comparison.scrape_max_age_seconds=15`，并在 `proof.reasons` 中列出 `readiness_scrape_timing_checked`。旧证据仍可按原规则对照，缺少核验记录时省略这两项。此检查只约束探测与抓取的时序，不增加独立来源数，也无法单独满足 `clock_skew_checked`。

从规则集 `v0.51.0` 起，`healthy_peer_comparison` 还要核对整组实例的抓取时效和发布标签。例如，目标实例探测失败、另一实例探测通过，但两者分别运行在不同的发布标签下，诊断仍显示哪一个实例未就绪，健康对照则为 `missing`。

- 查看 `host_readiness_comparison`。`same_release_label` 表示整组探测与各自绑定一致后，发布标签是否全部相同。标签一致不能证明镜像相同。标签不同时，孤立探测失败的原因列表会包含 `host_peer_release_mismatch`。
- `scrape_max_age_seconds` 与 `container_scrape_max_age_seconds` 必须均为 15。后者要求[容器内存、启动时间和 OOM 三条证据](docs/demo.md#宿主机与容器观测)完整且都带有时效记录。每个实例的启动时间须与样本一致，并覆盖最早的 5 分钟 OOM 统计窗口。通过时会列出 `container_scrape_timing_checked`。
- 孤立探测失败时，任一时效条件缺失会列出 `host_peer_scrape_timing_unverified`。历史记录仍可用于观察 OOM 窗口与影响范围。若同组其他实例有匹配的 HTTP 5xx，仍优先记为反证。即使健康对照成立，也不会增加独立来源数或排除代码变更。

从规则集 `v0.41.0` 起，宿主机压力候选会将已选定的三个采样点与同项目、服务和环境下唯一一次可核验的成功部署对照。`host_deployment_timing` 返回部署证据 ID（`deployment_evidence_id`）、UTC 起止时刻（`deployment_start`、`deployment_end`）和 `relation`。三项宿主机指标须同一实例、同一网格，快照唯一、完整且已核验抓取时效。此对照不依赖容器 OOM。部署缺失、重复、未完成、来源冲突或有多次可能相关的部署时，省略该字段。

| `relation` | 采样与部署的关系 | `proof.reasons` |
| --- | --- | --- |
| `before` | 最后一个采样点严格早于部署开始，削弱本次部署触发该段压力的解释 | `host_pressure_predates_deployment` |
| `after` | 第一个采样点严格晚于部署完成，无法确定压力从何时开始 | `host_pressure_sampled_after_deployment` |
| `overlap` | 采样窗口与部署区间重叠或边界相接，无法确定严格先后 | `host_pressure_overlaps_deployment` |

部署记录只提供时间背景，既不支持也不否定宿主机压力本身。因此它只在 `host_deployment_timing` 中引用，不增加独立支持来源，不设置 `trigger_change`，也不满足 `clock_skew_checked`。

从规则集 `v0.42.0` 起，宿主机压力候选会检查同一查询窗口内 Runtime 保存的 Loki 生命周期日志。若已核验的三项宿主机指标与唯一一份日志快照属于同一服务、环境、宿主机和映射版本，且日志快照同时标记时间偏差和窗口外事件，规则会逐条核对保留的显式映射事件。只有事件本身标为窗口外且时间戳超出查询起止边界超过五分钟，`clock_skew_checked` 才为 `contradicted`，`proof.reasons` 包含 `runtime_log_timestamp_out_of_bounds`。

例如查询 10:00 至 10:10，10:15 整仍在容差内，10:15:01 则超出容差。其他宿主机引发的服务级告警、未映射日志、重复快照或没有超限记录时，仅凭这些日志无法判定时间一致。这项检查只能发现时间冲突，无法测量时钟偏移、确认同步或证明容器重启。只将该日志证据 ID 列为反证，不增加独立支持来源，不返回日志原文。

从规则集 `v0.46.0` 起，宿主机压力候选命中 OOM 估算后，还会检查[应用时间与抓取时间的差值](docs/demo.md#核对应用时间与抓取时间)。可选模板 `prometheus.service.clock_difference.v1` 返回应用时间减去 Prometheus 原始样本时间的秒数。它与资源指标共用 Prometheus 来源。

- 只使用与 Runtime 窗口、步长及服务范围一致的唯一完整快照。应用实例和发布标签须匹配该宿主机的显式容器绑定，容器在观测期内保持同一实例。检查区间从选中的压力首点到关联 OOM 估算终点，含两端。
- 若目标或同组映射实例的差值绝对值超过 300 秒，`clock_skew_checked` 为 `contradicted`，原因码为 `service_clock_difference_out_of_bounds`。保留压力和 OOM 估算，暂停就绪与请求失败对照。时差证据只作反证，同时存在 Loki 时间冲突时保留两条引用。
- `host_clock_conflict` 返回匿名容器 ID、UTC 求值时刻 `sampled_at`、带符号的 `difference_seconds` 和 `evidence_id`。多次超限取最早一次，同一时刻按匿名容器 ID 升序选择。未授权、缺少有效证据或未超限时省略该字段。没有冲突不能证明时钟同步，也不提升置信度。

从规则集 `v0.43.0` 起，若只有命中 OOM 估算的容器未就绪，宿主机候选还会检查同一估算窗口内的 HTTP 5xx。现有 `loki.service.slow_queries.v1` 固定查询也会返回含 `duration_ms` 的请求完成日志。规则只使用唯一、完整且无后续页的首屏结果，要求项目、服务、环境、宿主机、运行时、容器和发布标签与显式绑定及日志正文一致，`request completed` 的应用时间与 Loki 时间相同。不会把请求耗时当作慢 SQL。

- 目标容器记录了 5xx 时，`affected_scope_confirmed` 追加 Loki 证据，原因码为 `mapped_target_http_5xx`。这能佐证请求失败，不能证明资源耗尽或发布因果。仅凭这些证据最高为 `MEDIUM`，使用部分采集的 Runtime 证据时仍为 `LOW`。
- 同组其他实例也可能在探测就绪时返回 5xx。此时 `healthy_peer_comparison` 为 `contradicted`，原因码为 `mapped_peer_http_5xx`。即便同页还记录了目标失败，该页也只作反证。就绪对照仍描述探测结果。
- 可选字段 `host_request_failure` 给出匿名 `container_id`、UTC 完成时间 `completed_at`、HTTP 状态码 `status` 和日志 `evidence_id`。优先展示对照实例的失败，同类取最早一次，同一时刻按容器 ID 和状态码升序选择。日志正文和路由不会返回。存在已识别的时间冲突、日志不完整或没有匹配记录时省略该字段，无法据此认定所有请求都成功。

从规则集 `v0.44.0` 起，宿主机候选也可用容器启动时间变化和 Loki 日志满足 `matching_runtime_event`。例如宿主机在 10:00、10:02、10:04 出现压力，同一显式映射容器的内存也在这三点连续增长。10:06 的采样首次显示启动时间改为 10:05，且该容器在 10:05:30 记录了 `container restarted`，则返回 `host_pressure_followed_by_restart_signal`。

- 内存、启动时间和日志须与宿主机作用域、映射版本和观测窗口一致。指标采样完整，整窗启动时间只允许一次变化。新启动时间必须是整数秒，晚于压力末点且不晚于下一采样。日志须在新启动时刻至该采样之间，含两端，最多相隔五分钟。去掉首尾空白后整行须为 `container restarted`。截断、时间冲突或重复快照均不能用于此关联。
- 采集器遇到启动时间变化时会留空实例 ID。此路径核对原始采样，保留采集缺口，不放宽 OOM 和就绪对照的稳定实例要求。可选数组 `host_restart_signals` 按匿名 `container_id` 排序，每个容器给出 `reported_start`、最早匹配的 `logged_at`（均为 UTC）和 `log_evidence_id`。
- 生命周期日志未经核验，置信度仍为 `LOW`。日志可佐证时间关联，不能确认 Docker 重启、资源耗尽、业务影响或发布因果。缺少匹配日志也无法排除重启。

从规则集 `v0.47.0` 起，宿主机压力候选可以用[应用堆样本](docs/demo.md#核对应用堆样本)复核容器内存增长。仅在一个显式映射的稳定容器命中后续 OOM 估算，且没有已知的应用时差或 Runtime 日志时间冲突时使用。

- 固定模板 `loki.service.heap_samples.v1` 必须返回唯一完整首屏，窗口与 Runtime 对齐。压力首末点之间按相邻采样时刻的中点划分三段。每段都要有目标实例的样本，全部样本按时间严格递增，堆对象字节数也须逐次上升。
- 命中时 `host_heap_growth` 返回匿名 `container_id`、`evidence_id` 和按时间排列的 `samples`，每项含 `observed_at` 与 `heap_objects_bytes`。原因码为 `mapped_heap_growth`。该证据只支持 `matching_runtime_event`，与请求日志共计一个 Loki 来源。
- 仅移除 `independent_resource_corroboration` 缺口，保留 `host_pressure_causality_unproven`。堆增长可能来自正常分配或尚未回收的对象，不能确认内存泄漏、OOM 原因或业务影响。

从规则集 `v0.48.0` 起，宿主机候选可以用已采集的 Prometheus 和 Loki 证据[验证采样时差是否影响判断](docs/demo.md#核对跨系统采样时间)。`clock_skew_checked` 的三种结果如下。

| 结果 | 判断依据 |
| --- | --- |
| `contradicted` | 优先保留已有的应用时差或 Runtime 日志时间超限反证，沿用五分钟阈值。 |
| `satisfied` | 单个 OOM 目标的堆增长与独立探测失败均已匹配，整组就绪抓取时效已核验，同组没有已匹配的其他实例 5xx。所有映射实例时差序列完整，含零的时差跨度小于 15 秒，按该范围平移应用时间不会改变日志分段、堆样本先后或失败请求与 OOM 窗口的关系。 |
| `missing` | 缺少必要样本、绑定或时效核验，或时差足以改变判断，但没有明确超限反证。保留原有观测。 |

通过时，`proof.reasons` 包含 `sampled_host_clock_alignment`。`host_clock_alignment` 返回时差证据 ID、核验的实例数 `instance_count`、总样本数 `sample_count` 和实测时差极值 `min_difference_seconds`、`max_difference_seconds`。证明项引用对应的 Runtime、就绪、时差、堆和已匹配请求证据。来源仍为 Prometheus 和 Loki 两类。该检查无法证明采样间隔内始终同步。

证明策略 `v1.15.0` 为宿主机候选增加高置信必需项 `stronger_code_alternatives_checked`。从规则集 `v0.49.0`、证明策略 `v1.16.0` 起，诊断会检查同一实例上已部署的配置变更。下列条件须同时成立。

- 同一调查和登记服务已有 `HIGH` 配置候选。其唯一成功部署已与发布目录核对，GitHub Diff 改动了重复报错的配置键，通用错误页与配置错误页吻合，单实例依赖探测全部就绪。还会核对首个关联 PR 的编号、完整 Diff 的字节数和摘要。单独的部署记录无法充当代码证据。
- 该宿主机上只有一个映射实例，命中压力后的 OOM 估算。容器启动时间在部署区间内，压力首点严格晚于部署结束。就绪序列通过抓取时效核验，观测窗口和步长与 Runtime 一致。主机、应用容器及发布标签须与映射一致。
- 必须有完整时差样本，含零的跨度小于 15 秒，且无已知时间冲突。将配置错误时间按时差范围移动后，整组错误仍须在压力首末点之间、首末就绪采样之间，先后顺序不能颠倒或相接。此核对只用于关联配置错误，不能单独满足 `clock_skew_checked`。

命中时，宿主机的 `stronger_code_alternatives_checked` 为 `contradicted`，原因包含 `competing_deployed_configuration_change` 和 `conflicting_candidates`。宿主机置信等级降为 `INCONCLUSIVE`，保留压力和 OOM 观测。配置候选保留自身的证据与等级。两种现象可以并存，不能据此认定配置变更导致 OOM。

通过 `host_code_conflict.rule_id` 和 `service_id` 可定位同一响应中的配置候选，再查其部署、日志和就绪证据。`container_id` 为匿名容器 ID，`github_evidence_id` 和 `clock_evidence_id` 可回查变更和时差。仅把 GitHub 记录列为宿主机的代码反证，沿用其部署来源组，不增加独立支持来源。

从规则集 `v0.50.0` 起，宿主机候选还会检查已部署的 SQL 变更。例如，接口和数据库 P95 在 10:00、10:01、10:02 同步上升，宿主机指标在这三点满足平稳对照，随后在 10:02、10:03、10:04 出现压力趋势。两个窗口共用 10:02 这个采样点。后续的压力观测不足以解释此前的延迟上升。

- 同一调查和服务的慢 SQL 候选须已达到 `HIGH`。它必须引用同一组三条宿主机指标，唯一的数据库耗时上升区间须在压力首点结束。出现其他可能的上升区间或两个窗口之间有空档时，不引用该变更。
- 沿用单个映射容器、部署期间启动、压力后 OOM 估算及就绪抓取时效要求。完整慢查询页中，每条日志的应用时间须与 Loki 一致，主机、容器、发布版本须与绑定吻合。时差检查从慢 SQL 上升首点延伸至 OOM 估算末点，含零跨度须小于 15 秒。按该范围校正后，每次慢查询仍须严格晚于上升首点且早于压力首点。
- 命中后，`host_code_conflict.rule_id` 指向慢 SQL 候选。宿主机降为 `INCONCLUSIVE`，返回 `competing_deployed_query_change` 和 `conflicting_candidates`，仅将 GitHub 变更作为反证。慢 SQL 候选保留自身等级。关联不能证明 SQL 变更引发了延迟、资源压力或 OOM。

未命中配置或慢 SQL 反证时，代码检查默认保持 `missing`。例如，追加一份同窗就绪快照后，配置候选无法再依赖唯一的就绪证据，重新诊断会撤销这条反证。缺少反证本身不能提高置信度。

从规则集 `v0.52.0` 起，宿主机候选可以核对**同一版本的再次部署**。例如，先后两次部署登记了相同的提交和镜像，全部映射实例在第二次部署期间启动。随后只有一个实例出现内存增长、OOM 正估算、探测失败和 HTTP 5xx，其他实例通过健康对照。满足以下全部条件时，`stronger_code_alternatives_checked` 才能为 `satisfied`。

- 同一项目、服务和环境恰有两次已核对发布目录的成功部署。两段时间严格分离，均在观测开始前完成。Release ID、版本、Commit SHA、镜像摘要和实例数须相同，数量与映射组一致，每个实例的发布标签与启动时间均符合第二次部署。
- 同服务恰有两份完整的 GitHub 快照，各自对应一个部署事件。提交和作者时间一致，作者时间不晚于首次部署开始。响应摘要及已存变更内容须一致，只有一个关联 PR，Diff 摘要和文件清单须通过核对。出现重复记录、变更内容被截断或清单与 Diff 文件头不符时不采用。
- 宿主机压力、唯一目标 OOM 窗口、应用堆增长、健康对照、采样时差和目标 HTTP 5xx 都须匹配。同服务出现配置或慢 SQL 候选时，即使尚不足以作为明确反证，也不采用这项正向判断。

通过时，`host_redeployment` 分别返回前后两次部署及对应 GitHub 快照的四个证据 ID，`proof.reasons` 包含 `same_release_redeployed`。两份 GitHub 证据合计一个部署来源，加上 Prometheus 和 Loki 共三类来源。此时资源压力候选可达 `HIGH`。这降低了第二次部署引入新代码的可能性，无法证明运行中的镜像身份，也不能排除既有缺陷或外部配置变化。`trigger_change` 仍为空，保留 `host_pressure_causality_unproven`。

从规则集 `v0.27.0` 起，慢 SQL 候选要求两种观测在同一服务的重叠窗口内同时达到演示环境的 150 毫秒阈值。

- `loki.service.slow_queries.v1` 的日志须为完整的 JSON 事件，顶层 `msg` 为 `slow query observed`，`success` 为 `true`，数值 `duration_ms` 至少为 150。仅有 `query_id` 或 `duration_ms` 的普通请求、测试查询、截断行、重复字段和未标明来源的日志都不能作为依据。
- `prometheus.database.query_latency.v1` 的查询耗时 P95 至少有一个样本达到 0.15 秒，`operation` 与日志一致。支持 `SELECT`、`INSERT`、`UPDATE` 和 `DELETE`。显式单位、服务和环境不能与模板或调查登记冲突。
- 证明数据库延迟上升时，三个连续递增样本必须来自同一操作，最后一点达到阈值，日志时刻落在第一点之后且不晚于第三点。业务延迟同步上升还须覆盖同一条日志，且两组三点都在共同窗口内。空值不能充当零值基线。

缺少合格日志时返回 `slow_query_log_in_window` 缺口。有合格日志但没有同操作、达到阈值的指标与之配对时返回 `slow_query_observation_pair`。旧记录缺少结构化事件或操作标签时，重新诊断可能不再得到原候选。原始证据仍可在时间线查看。

从规则集 `v0.28.0` 起，慢 SQL 候选还会检查流量突增。调查登记须匹配，慢查询日志的 `service`、`env` 标签须与登记一致。数据库 P95、接口 P95 和 `prometheus.service.request_rate.v1` 各须有唯一、完整的同范围快照，窗口和步长一致，且各条序列覆盖全部采样点。

在包含慢查询事件的同三个连续采样点上，若数据库 P95、接口 P95 和该接口同一路由的五分钟请求速率都严格递增，且请求速率从正值增至至少两倍，`resource_and_traffic_alternatives_checked` 标为 `contradicted`。例如请求速率从 10 经 15 增至 20 次/秒时，`proof.reasons` 会包含 `concurrent_route_traffic_surge`。流量证据仅计入反证，候选最高为 `MEDIUM`。这个阈值用于提示负载上升这一替代解释，无法把具体请求与 SQL 绑定。流量平稳、采样错位或缺少完整证据时，无法确认流量突增，仍需检查其他可能原因。

从规则集 `v0.29.0` 起，即使缺少请求速率，诊断也能检查记录慢查询的应用宿主机是否同时出现资源压力。

- Loki 流的项目、服务和环境须匹配调查登记。慢查询事件正文和流标签须指向同一 `host` 和 `docker-compose` 运行时。不能从同页其他事件借用宿主机身份。
- 对该服务和环境下的这台宿主机，Runtime 的 CPU、可用内存和一分钟负载须来自同一映射版本、同一采集实例，每项快照唯一。查询窗口和步长须与两条延迟曲线一致，样本齐全且无过期或时钟偏差。沿用宿主机对照的批次缺口规则，指标本身不完整时不采用。
- 在包含这条慢查询事件的同三个连续采样点上，若接口和数据库 P95 同步升高、CPU 和负载严格递增、可用内存严格递减，`proof.reasons` 会包含 `concurrent_host_resource_pressure`。三份宿主机指标仅作为反证引用，不增加支持来源数。

宿主机压力或流量突增任一成立时，`resource_and_traffic_alternatives_checked` 为 `contradicted`。两者可同时列出。仅有这两项且均未观测到压力或突增时，检查保留 `missing`。上述趋势无法确定宿主机已饱和，也无法据此定位数据库服务器或判定根因。

从规则集 `v0.30.0` 起，`relevant_deployment_change` 可以把慢查询关联到已部署的 SQL 文件变更。

- 同一条成功的慢查询事件须落在数据库与接口 P95 同步上升的三个采样点内。Loki 流的项目、服务和环境须匹配调查登记，流标签和事件正文的 `release` 须与部署版本一致。`query_sha256` 是仓库相对路径、一个换行符和完整文件内容（含末尾换行）的 SHA-256 小写十六进制摘要。
- 对应范围内只有一次已完成、成功且与发布目录核对一致的单实例部署。部署完成时间不晚于上升区间起点，慢查询在部署完成后两小时内发生。GitHub 证据须唯一、完整，部署事件 ID 和提交 SHA 均匹配。
- 当前只识别单个普通文件 `queries/*.sql`（允许上级目录）中一行 `SELECT` 替换另一行 `SELECT` 的独立提交。完整 Diff 的摘要、路径、文件清单和补丁须一致，新语句算出的指纹须与日志完全相同。重命名、多文件、多行、注释、脱敏、截断和纯空白或大小写变更均不采用。

匹配时，`proof.reasons` 包含 `deployed_query_change_matched`。部署和 GitHub 两条引用只计一个独立来源。旧日志缺少指纹或证据有歧义时，此项保持 `missing`。变更关联不能证明延迟由部署引起，`trigger_change` 保持为空。仅有变更关联时，慢 SQL 置信度最高为 `MEDIUM`。

从规则集 `v0.31.0`、证明策略 `v1.14.0` 起，慢 SQL 增加高置信必需项 `dependency_probes_ready`。诊断通过 `prometheus.service.readiness.v1` 检查记录慢查询的实例在接口和数据库 P95 同步上升期间能否访问依赖。inventory 探测会执行库存读取，探测失败也可能与表结构或种子数据有关。

- Loki 流的项目、服务和环境须与调查登记匹配。主机、容器、发布和运行时须在日志正文与流标签中一致，并对应唯一的探测序列。探测快照须完整、无警告，与两条延迟曲线的窗口和步长一致。其他实例的探测结果不能代替目标实例。
- 每段匹配的三点上升区间内，每条相关事件对应的三个探测值均为 1 时，检查为 `satisfied`，返回 `slow_query_dependency_probes_ready`。探测证据加入支持列表，仍与延迟指标合计一个 Prometheus 来源。
- 任一匹配事件恰逢探测值为 0，或紧邻事件前后的两个探测值都为 0，检查为 `contradicted`，返回 `slow_query_dependency_probe_failed`。探测只作为反证引用。其他事件探测成功不能抵消这条反证。
- 无明确反证时，身份缺失、快照重复、采样缺口或只在事件一侧观察到失败，检查保留 `missing`。采样通过无法排除间歇故障或数据库资源瓶颈，缺少资源对照时仍至多为 `MEDIUM`。

从规则集 `v0.32.0` 起，慢 SQL 还会检查[数据库连接池等待](docs/demo.md#查看数据库连接池等待)。客户端耗时包含获取连接的时间。若产生慢查询的实例在接口和数据库 P95 同步上升的三个采样点上，累计等待次数从 2 增至 3 再增至 5，说明两个间隔都观察到新增等待。此时 `resource_and_traffic_alternatives_checked` 为 `contradicted`，`proof.reasons` 包含 `concurrent_database_pool_waits`。等待快照只作反证，可与流量突增、宿主机压力同时列出。

检查要求项目、服务、环境、主机、容器、运行时和发布标签一致，且快照唯一、完整、与延迟采样对齐。计数回退、单个间隔增加或只有其他副本在排队时，不引用该指标。若也没有流量和宿主机反证，该项仍为 `missing`。实例级计数无法判断某条 SQL 是否排队，也不能据此推断数据库服务器饱和。

从规则集 `v0.33.0` 起，慢 SQL 还会检查[PostgreSQL 锁等待](docs/demo.md#查看-postgresql-锁等待)。`prometheus.database.lock_waits.v1` 统计 inventory 在执行查询期间从 PostgreSQL 观察到的锁等待。沿用连接池等待的实例和采样对齐要求。若同步上升的两个采样间隔都有新增观测，则将 `resource_and_traffic_alternatives_checked` 标为 `contradicted`，并返回 `concurrent_database_lock_waits`。锁等待和获取连接时的排队分别引用，可同时成立，均不增加支持来源数。

计数只反映实例上被采样到的等待，无法证明某条慢查询被锁阻塞。漏采、计数持平或只在一个间隔增长时，不据此认定数据库健康。

从规则集 `v0.34.0` 起，慢 SQL 也会检查 [PostgreSQL I/O 等待](docs/demo.md#查看-postgresql-io-等待)。如果慢查询日志对应的实例在接口和数据库 P95 同步上升的两个连续采样间隔内都新增了 I/O 等待观测，`resource_and_traffic_alternatives_checked` 标为 `contradicted`，原因码为 `concurrent_database_io_waits`。连接池、锁和 I/O 等待分别作为反证引用，不增加独立支持来源数。三者的快照分别校验，例如 I/O 快照冲突时仅撤回 I/O 引用。

I/O 等待次数无法定位具体 SQL，也无法证明磁盘饱和。

从规则集 `v0.35.0` 起，慢 SQL 会检查[演示数据库容器压力](docs/demo.md#查看数据库容器压力)。在包含慢查询日志的同一段接口和数据库 P95 同步上升窗口内，若三个连续采样点的 CPU 或 I/O 压力均达到 10%，则分别引用 `concurrent_database_cpu_pressure` 或 `concurrent_database_io_pressure`，将 `resource_and_traffic_alternatives_checked` 标为 `contradicted`。例如 CPU 压力为 12%、10%、11% 时成立，12%、9%、11% 时不成立。

这是容器范围的反证。阈值是演示规则的启发式选择，低读数或缺测不能排除数据库瓶颈。两项均不增加独立支持来源数。

从规则集 `v0.36.0` 起，慢 SQL 可用九份完整证据完成 `resource_and_traffic_alternatives_checked` 检查。诊断要求单一路由、单一数据库操作和唯一的 P95 同步上升区间。慢查询日志须为同窗、唯一且完整的首个查询页。页内每条事件都须落在这三个采样点覆盖的区间，指向同一项目、服务、环境、宿主机、容器、发布版本和 SQL 指纹。各指标快照须唯一、完整、窗口和步长一致，步长至少 15 秒。

| 对照 | 三个连续采样点须满足的条件 |
| --- | --- |
| 同一路由的请求速率 | 始终为正且不增加 |
| 应用宿主机 CPU、一分钟负载和可用内存 | CPU 使用量低于 1 核，负载低于 1，两者均不增加。可用内存至少 1 GiB 且不减少 |
| 连接池、PostgreSQL 锁和 I/O 等待 | 同一实例的三条累计计数各自保持不变 |
| 演示数据库容器 CPU 和 I/O 压力 | 两项均低于 10% 且不增加 |

例如请求速率为 10、11、10 时，既未达到流量突增条件，也不满足对照条件。若没有其他反证，检查保持 `missing`。有明确反证时优先返回 `contradicted`。全部对照通过时返回 `satisfied` 和 `sampled_slow_query_resource_controls`，引用九个证据 ID。同源指标只计一个 Prometheus 来源。

只有其余证明项也通过，包括已部署 SQL 变更匹配和依赖就绪，且证据完整、时间和范围一致、没有显著反证，候选才可达到 `HIGH`。以上阈值用于演示，采样无法排除间歇性竞争，也不能证明发布导致延迟。

同一 cgroup 在重启前后可能保留相同的容器 ID。若启动时间序列变化，或 CPU、内存、OOM、启动时间中的任一求值点早于唯一可见的启动时间，Runtime 保留容器 ID、各条样本及最后观测时间，标记 `container_incarnation_ambiguous`，不为整段窗口分配单一 `instance_id`。求值点超出窗口结束时间即标记 `clock_skew`，容器状态为 `unknown`。替换容器后可用原 ID 读取历史。用 [`make runtime-smoke`](docs/demo.md#双副本重启与替换验收) 复核两个副本的内存变化、重启及替换。

从 `v0.37.0` 起，Runtime 可单独核验[宿主机采样](docs/demo.md#宿主机与容器观测)。同一宿主机、同一采集实例的三项指标都通过原始采样时效和完整网格检查后，可作为 `COMPLETE` 对照。容器与日志的缺口仍留在各自记录中。`PARTIAL` 宿主机证据仍只能用于发现慢 SQL 反证。测试用受控指标和日志经 Runtime 采集器、PostgreSQL 和 API 验证置信等级，尚未验证真实演示环境能达到 `HIGH`。

从规则集 `v0.26.0` 起，配置错误候选可通过 `dependency_network_alternatives_checked` 检查。只有同时满足以下条件，候选才可达到 `HIGH`。

- 调查登记的项目、服务和环境匹配。同服务只有一份已核对的成功部署和一份对应的 GitHub 证据。部署只涉及一个实例，提交 Diff 修改了日志明确指出的配置键，所有错误均在部署完成后两小时内出现。
- `loki.service.config_errors.v1` 和 `loki.service.errors.v1` 在同一窗口内各有一份完整、未按级别过滤的倒序首页，且无后续页。两页只能包含相同实例在不同时间重复报告的同一条纯文本配置错误，例如 `configuration error: missing key "DB_HOST"`。至少两次，首尾相隔不超过两个探测步长。新采集的 Loki 首页会记录 `query_parameters.first_page=true`。历史记录缺少该标记时，无法确定是否有更早返回的页面，保持原有等级上限。
- `prometheus.service.readiness.v1` 在按毫秒对齐的窗口内只有一条完整序列。项目、服务、环境、主机、容器、运行时和发布标签与日志一致，发布标签匹配部署版本。至少三个等间隔样本全部就绪，且错误前后都有采样。

检查通过时，`proof.reasons` 包含 `configuration_dependency_probes_ready`。五份证据按部署、Loki 和 Prometheus 计为三个来源。其他错误、失败或缺失的探测、重复快照及范围冲突都会让该检查保持 `missing`。检查仅覆盖已采样的依赖和固定模板命中的错误，无法排除短暂的网络故障或未监测的依赖问题。候选保留 `configuration_error_causality_unproven`，不指定触发变更。

从规则集 `v0.13.0` 起，`peer_memory_comparison` 只比较同一份 Runtime 内存快照中身份唯一、相互列为对照的显式映射容器。目标与对照容器都须按记录的查询步长覆盖完整窗口，至少有三个采样点。旧数据缺步长、缺点、时间错位或关系有歧义时，相应对照进入 `unavailable_container_ids`。若目标身份本身重复，该快照不能为它生成候选。其他可用容器仍可独立比较，已有的单容器增长信号也可保留。`increasing_container_ids` 只说明对照容器在窗口内出现过递增趋势。

从规则集 `v0.14.0` 起，每份对照快照的 `concurrent_growth` 数组记录目标与对照容器在同一组连续三个采样点上内存都严格递增的情况。每个对照容器只返回最早匹配的三个点的起止时间（`start`、`end`），按 `container_id` 排序，可用快照的 `evidence_id` 回查。例如每分钟采样一次，目标在 10:00 至 10:02 增长，对照在 10:01 至 10:03 增长，只有两个共同采样点，数组为空。不可比较的容器仍列在 `unavailable_container_ids`。共同增长不能证明两次采样之间的变化、实例健康、版本差异或共同原因，不增加独立证据数，也不改变置信等级。

从规则集 `v0.21.0` 起，`peer_memory_comparison.snapshots[].cross_release_growth` 检查同一主机和映射版本内不同发布标签的内存曲线。只比较当前快照中显式映射的容器和同作用域就绪序列，双方须逐一匹配。就绪值为 0 的样本仍可用于核对标签。这里的标签范围仅限本次观测，不能代表所有已部署版本。

| `all_labels_concurrent` | 含义 |
| --- | --- |
| `true` | 目标容器连续三个采样点严格递增，且其他每个标签下都至少有一个容器在这三个点严格递增。`start`、`end` 和 `growing_container_ids` 给出最早共同窗口及其中增长的容器。 |
| `false` | 至少有两个标签且覆盖完整，未找到符合条件的共同窗口。分别与不同容器在不同时间增长仍属于这种情况。 |
| `null` | `missing` 指明内存或对照关系不完整（`memory_coverage_incomplete`）、标签覆盖不完整（`release_coverage_incomplete`）或只有一个标签（`distinct_release_labels`）。 |

标签匹配完整时可用 `label_count`、`readiness_evidence_id` 和快照 `evidence_id` 回查。出现共同窗口时，`proof.reasons` 增加 `memory_growth_across_release_labels`，提示排查多个发布共同受到的影响。标签未经镜像核验，不能据此否定部署时序。该提示不新增独立来源或改变置信等级。

从规则集 `v0.22.0`、证明策略 `v1.13.0` 起，内存候选增加高置信证明义务 `growth_isolated_to_one_release_label`。当各标签同步增长，且同一项目、服务、环境下的部署记录与观测标签一一对应时，诊断会检查每次部署是否在观测开始前或开始时成功完成、与发布目录核对一致（`MATCHED`）且无冲突。各版本的 Release ID、Commit SHA 和镜像摘要均须互不重复。候选须只有一份增长快照，同一查询范围内的内存快照和每个部署事件也须唯一，过期修订同样计入。部分采集沿用内存时序的缺口限制，未解释的缺口阻止反证成立。

满足这些条件时，`cross_release_growth.deployment_evidence_ids` 返回排序后的部署证据 ID。就绪和部署证据共同反驳“增长仅出现在一个发布标签”，该义务标记为 `contradicted`，并增加 `concurrent_growth_across_deployed_releases` 原因。内存证据仍只支持增长信号，反证不增加独立支持来源，置信度最高为 `MEDIUM`。缺少同步增长本身不能证明增长仅限一个版本。发布目录核对无法验证容器实际运行的镜像，也无法排除多个版本共有的缺陷。

从规则集 `v0.23.0` 起，`growth_isolated_to_one_release_label` 也可以返回 `satisfied`。在上述相同的完整映射、标签核对和部署约束下，只有一个观测标签出现连续三点增长时，诊断还会检查以下条件。

- 全部映射实例的启动时间在窗口内保持不变，且不早于各自标签对应的部署开始时间。
- 其他标签的每个实例都满足下文 `sampled_control.status=candidate` 的条件，且整段内存曲线逐点持平或下降。哪怕只有一步上升，也不能作为支持证据。
- 启动时间和 OOM 快照必须与内存窗口及步长对齐，部分采集沿用内存时序的缺口限制。无法确认以上条件且没有同步增长反证时，证明项保持 `missing`。

满足时，`proof.reasons` 增加 `growth_observed_on_one_release_label`。通过 `cross_release_growth.control_metric_evidence_ids` 回查启动时间和 OOM 指标，通过 `deployment_evidence_ids` 回查部署记录。证明项同时引用内存和就绪证据。所有 Prometheus 指标合计一个来源族，部署记录合计另一个。部分证据仍限制为 `LOW`，完整证据仍保留健康与因果缺口，不能仅凭此项达到 `HIGH`。

从规则集 `v0.24.0` 起，调查中有多个部署时，诊断可以按目标标签核对增长时序。单标签增长对照成立的快照会在 `cross_release_growth.target_label_deployment_evidence_id` 标出该标签对应的部署。即使另一个版本部署得更晚，也只使用目标记录。这个字段本身只表示标签匹配。

要满足 `growth_started_after_deployment`，候选还需满足上述单标签增长证明，且内存与启动时间快照唯一、完整度相同、采样网格一致。容器启动时间必须落在目标部署的起止时间内（含两端）。核对启动时间与首个采样的先后顺序时保留小数秒。从观测窗口起，内存必须先保持不变，部署完成时刻之后至少有三个相同的基线值，随后至少三个采样值逐点上升，直到窗口末尾。例如 `100, 100, 100, 110, 120, 130` 可以通过，前提是首个样本晚于部署完成。只有两个基线值或上升中断时，时序证明保持 `missing`。

满足时，`proof.reasons` 增加 `growth_after_matched_rollout`，时序证明引用目标部署、就绪、启动时间和内存四份证据，并继续检查服务流量。此路径只能说明采样中本轮增长的先后顺序，无法重建部署前的内存水平或证明发布导致泄漏。单次部署仍沿用原来的跨部署基线和反证规则。

从规则集 `v0.15.0` 起，`peer_memory_comparison.snapshots[]` 可附带 `host_memory_comparison`。诊断只对照同一调查、宿主机、服务、环境、Runtime 映射版本和观测窗口内唯一的宿主机可用内存快照。两条曲线须按相同步长覆盖全部采样点。即使整批 Runtime 数据因缺少健康或抓取时效证明标为 `PARTIAL`，仍可比较其中完整有效的曲线。

- 无法比较时省略 `host_memory_comparison`，例如缺点、快照重复或宿主机测量过期。
- 可以比较时返回 `host_id` 和宿主机的 `evidence_id`。若在连续三个采样点上容器内存严格递增、宿主机可用内存严格递减，`concurrent_decline` 给出首次匹配的 `start` 和 `end`，否则为 `null`。
- 单独的内存曲线对照只记录查询时刻的趋势，不增加独立来源或改变置信等级。

从规则集 `v0.25.0` 起，`healthy_peer_or_host_comparison` 可通过同一宿主机上的资源与实例对照满足。单标签增长对照须先成立，其他标签的所有实例都要通过筛选。诊断还会检查以下条件。

- 宿主机 CPU、可用内存和一分钟负载来自同一非空采集实例。各指标在对应查询范围内只有一份快照，与容器内存的窗口、步长一致，有可回查的来源，末次观测和延迟与最后一个采样点相符。完整度通常须一致。从 `v0.37.0` 起，三项宿主机证据均为 `COMPLETE` 且都带有 `host_scrape_max_age_seconds=15` 时，也能与符合原有缺口限制的 `PARTIAL` 容器内存做对照。
- 整段窗口内，可用内存始终大于零且逐点持平或上升，CPU 用量和负载逐点持平或下降。即使只有一个点反向变化，证明项也保持 `missing`。缺少数值或值为 `null` 的样本不能用作零值基线或对照。

满足时，`proof.reasons` 增加 `sampled_host_and_peer_control`。证明项引用三份宿主机指标及容器内存、就绪、启动时间、OOM 共七份证据。这些指标仍只算一个 Prometheus 来源族，部署记录另计。对照只说明采样中没有同步恶化，不能证明宿主机有充足余量、实例持续健康或发布导致泄漏。

从规则集 `v0.53.0` 起，内存证据为 `COMPLETE` 时，诊断还要核对这七份记录各自的原始抓取时效标记。宿主机三项指标须带有 `host_scrape_max_age_seconds=15`，容器内存、启动时间和 OOM 须带有 `container_scrape_max_age_seconds=15`，就绪探测须带有 `readiness_scrape_max_age_seconds=15`。即便采样网格完整，只要有一份标记缺失或不符合上述约束，原本通过的对照就会变为 `missing`。此时 `proof.reasons` 增加 `memory_control_scrape_timing_unverified`，仍可查看采样趋势，置信度最高为 `MEDIUM`。

只有全部证明项满足、支持证据完整、至少两个独立来源族且无显著反证等条件都成立时，内存增长候选才可达到 `HIGH`。例如，两个不同版本的实例中只有一个在部署后持续增长，随后出现正值 OOM 估算，且流量、宿主机和另一实例的对照均通过。若支持证据中仍有 `PARTIAL`，置信度最高为 `LOW`。

内存候选的 `traffic_spike_checked` 使用 `prometheus.service.request_rate.v1` 的五分钟平均请求速率。新采集 Prometheus Evidence 在查询参数中保存服务与环境，取自已校验请求。检查要求可信注册作用域、已通过单次部署或目标标签核对的完整时序采样，以及同服务 UUID、服务 slug、环境的唯一完整流量证据。各路由必须覆盖内存基线和增长窗口的全部固定步长采样点，增长前至少三个采样值精确相等，增长期间均不高于该基线。流量上升、采样缺口、警告、重复快照及缺作用域的旧证据使该项保持 `missing`。同源指标仍只计一个 Prometheus 来源族。该检查只描述已观察的服务流量，采样间短峰、请求成本变化与容器间负载倾斜仍需进一步证据。Prometheus 查询边界、结果窗口和样本时间统一到毫秒精度，Runtime 同步采用该有效窗口。规范化后折叠的窗口会被拒绝。历史 Evidence 保留原值，无法形成有效网格时继续保留证据缺口。

在 Prometheus 数据源映射的 `template_ids` 中显式加入 `prometheus.service.readiness.v1` 后，Worker 会按服务和环境采集[演示实例的依赖就绪状态](docs/demo.md#查看依赖就绪状态)。在调查时间线筛选 `PROMETHEUS`，按模板 ID 查看证据详情中的实例、发布标签和 0/1 样本。已有映射保持原查询范围。管理员可在 Runtime 映射中[显式绑定实例和发布标签](docs/demo.md#为容器内存证据绑定就绪实例)，在内存证据中核对采集时的配置。仅有就绪记录时，诊断仍保留健康对照缺口。

新采集的七类 Runtime 指标 Evidence 在 `query_parameters.step` 保存采集器校验后的实际 Prometheus 查询步长，单位使用 duration 字符串。省略请求步长时记录有效默认值 `30s`；显式值限定为 5 秒至 5 分钟的整秒。Worker 拒绝返回步长与请求冲突的结果并记录 `invalid_response` 缺口。历史或旧采集器结果缺少步长时继续省略该字段并视为未知，不根据样本间距补填。Loki 生命周期 Evidence 沿用日志时间语义。

从规则集 `v0.18.0` 起，`peer_memory_comparison.snapshots[].peer_runtime` 按 `observed_container_ids` 的顺序列出可比较容器的运行记录。启动时间和 OOM 指标分别匹配同一宿主机、服务、环境、映射版本、窗口和采样步长，要求快照唯一且对应容器的曲线完整。各项独立判断，缺失或有歧义时该项返回 `null` 并省略对应证据 ID。

- `start_time_changed` 表示观测期内报告的启动时间是否发生变化。新启动时间须晚于上次采样且不晚于当前采样，异常跳变按未知处理。用 `start_time_evidence_id` 回查。
- `positive_oom_window` 表示完整落在观测期内的五分钟 OOM 窗口是否出现正估算。没有完整窗口时返回 `null`。用 `oom_evidence_id` 回查。
- `v0.19.0` 新增 `ready_at_all_samples`。有显式绑定、唯一且完整的就绪证据、相同查询窗口和步长时，所有采样点均为 1 返回 `true`，至少一个为 0 返回 `false`。用 `readiness_evidence_id` 回查。未采集、缺点、身份冲突或窗口不同均返回 `null`。

从 `v0.20.0` 起，`peer_runtime[].sampled_control` 汇总每个可比较实例在当前内存快照中的筛选结果。各窗口独立判断，不能用另一时间段的采样填补缺口。

| `status` | 判定与回查 |
| --- | --- |
| `candidate` | 内存样本有来源且未出现连续三个点递增，所有探测点均就绪，完整五分钟 OOM 窗口未出现正估算，启动时间未变。 |
| `excluded` | 至少观察到一项异常。`exclusions` 列出 `memory_growth`、`not_ready`、`positive_oom_window` 或 `start_time_changed`，同时保留缺失项。 |
| `unknown` | 未观察到排除信号，但 `missing` 中存在 `memory_source`、`readiness`、`oom_window` 或 `start_time`。 |

`same_release_label` 仅在目标与对照实例的绑定都匹配同一份完整就绪证据时比较发布标签，值为 `true` 或 `false`，否则为 `null`。可通过快照的 `evidence_id` 和实例的 `readiness_evidence_id` 核对。标签比较独立于筛选结果。采样无法证明实例持续健康或核实镜像版本。`healthy_peer_or_host_comparison` 还需满足上文的宿主机对照条件。单独的对照筛选结果不增加独立来源或改变置信等级。跨发布证明还需满足上文的部署及全组对照条件。

从规则集 `v0.17.0`、证明策略 `v1.12.0` 起，`oom_or_restart_after_growth` 也可通过内存增长后的 OOM 窗口满足。无需关联部署。内存、启动时间和 OOM 指标必须来自已登记作用域内同一显式映射的容器，各自只有一份快照，完整度、窗口和步长一致，采样完整且启动时间保持不变。部分采集沿用下文的缺口限制。

- 固定模板 `prometheus.runtime.container.oom_events.v1` 返回过去五分钟的增量估算。仅当原始查询样本为正、窗口左端及之前最近三个内存样本严格递增时，才记录 `oom_window_after_memory_growth`。例如 10:07 的估算覆盖 (10:02, 10:07]，每分钟采样时检查 10:00、10:01、10:02 的内存值。
- 解释中给出首个匹配窗口的 UTC 起止时间。重叠窗口不累加，派生摘要不能单独证明 OOM。三份指标只计一个 Prometheus 来源，不能确定事件次数、精确时刻或泄漏原因。
- 优先保留已有重启证据。若启动时间已用于反驳发布归因，同一记录不能再支持 OOM 判断，此时保留时序反证。

从规则集 `v0.16.0`、证明策略 `v1.11.0` 起，内存和启动时间两份 Runtime 证据均为 `PARTIAL` 时，仍可判断查询样本中的增长先后。两份摘要都必须标记为部分采集，并且明确列出的缺口仅限于健康对照未知、抓取时效未知、生命周期日志未经核验或缺失。目标曲线仍须完整、时间对齐且启动时间不变。若两份证据的完整度不同、缺口原因不明或采样有缺失，发布时序保持 `missing`。

在这些条件下，增长早于发布可作为时序反证，增长始于发布后可继续核对服务流量。原始缺口仍保留，置信等级最高为 `LOW`。查询时刻无法证明采集器抓取到了最新状态，也不能证明实例健康或发布导致增长。

从规则集 `v0.11.0`、证明策略 `v1.9.0` 起，判断容器内存是否在发布后开始增长时，内存与启动时间两份指标必须使用同一观测窗口和相同的有效查询步长。从窗口起点开始，每隔一个步长直到窗口结束，两份指标都须有对应样本。末尾不足一个步长时无需额外样本。例如每分钟查询一次，若两份指标都跳过了发布期间的两分钟，`growth_started_after_deployment` 和依赖它的 `traffic_spike_checked` 均为 `missing`。重算缺步长的历史证据时也按此降级，仍保留符合条件的增长信号。完整采样只说明查询返回了预期时间点，无法排除两次采样之间的变化，也不能单独证明发布导致泄漏。

规则集 `v0.12.0`、证明策略 `v1.10.0` 开始区分时序反证和数据缺失。在部署唯一、采样完整、容器启动时间保持不变的前提下，若截至窗口末尾的内存严格递增序列连续跨过发布窗口，且发布开始前和结束后各至少有三个点，`growth_started_after_deployment` 返回 `contradicted`，原因包含 `memory_growth_predates_deployment`。恰好落在发布起止时刻的点不计入两侧。内存曲线支持增长信号，部署记录与容器启动时间用于核对反证，不增加独立支持来源数，`traffic_spike_checked` 保持 `missing`。这只能说明本轮增长在发布前已经出现，无法判断发布是否改变增长速度。若增长中断后才重新上升，不能用早先的趋势反驳后一次增长的起点。

- Worker metrics：<http://127.0.0.1:8081/metrics>

按 `Ctrl+C` 会停止脚本启动的全部进程。默认连接 `postgres://$USER@127.0.0.1:5432/relythra?sslmode=disable`。连接凭据也可以从绝对路径文件注入，避免把密码写进仓库或命令行：

```bash
RELYTHRA_DATABASE_URL_REF='file:/run/secrets/relythra-database-url' \
  ./scripts/dev.sh
```

`RELYTHRA_DATABASE_URL_REF` 指向包含完整 PostgreSQL DSN 的文件。直接运行 API 或迁移命令时，也可使用 `RELYTHRA_DATABASE_PASSWORD_REF` 配合 `RELYTHRA_DATABASE_HOST`、`RELYTHRA_DATABASE_PORT`、`RELYTHRA_DATABASE_NAME`、`RELYTHRA_DATABASE_USER` 和 `RELYTHRA_DATABASE_SSL_MODE`。SecretRef 只接受 `env:NAME` 或 `file:/absolute/path`。

只检查环境、准备本地数据库并查看脚本将使用的地址，不启动服务：

```bash
RELYTHRA_DATASOURCE_ALLOWED_HOSTS=metrics.example.com \
RELYTHRA_DATASOURCE_ALLOWED_PORTS=9090 \
  ./scripts/dev.sh --check
```

`--check` 同样要求显式提供数据源 allowlist，以确保检查的配置与实际启动策略一致。

管理 API 默认关闭。需要在本地启用时，同时提供管理 Token 和数据源 allowlist，例如：

```bash
mkdir -p secrets
chmod 700 secrets
printf '%s' 'local-only-management-token' > secrets/management_token
chmod 600 secrets/management_token

RELYTHRA_ADMIN_TOKEN_REF="file:${PWD}/secrets/management_token" \
RELYTHRA_DATASOURCE_ALLOWED_HOSTS=metrics.example.com \
RELYTHRA_DATASOURCE_ALLOWED_PORTS=443 \
  ./scripts/dev.sh
```

示例 allowlist 只用于本地配置和固定模板查询计划。实际连接测试会解析主机，并且在没有显式开启 `RELYTHRA_DATASOURCE_ALLOW_HTTP` 或 `RELYTHRA_DATASOURCE_ALLOW_PRIVATE` 时拒绝 HTTP 或私有地址。

## 使用 Compose 启动

要求 Docker daemon 已启动。先创建一个不进入 Git 的本地密码文件，再复制非敏感路径配置：

```bash
mkdir -p secrets
chmod 700 secrets
read -rsp 'PostgreSQL password: ' DB_PASSWORD
printf '%s' "$DB_PASSWORD" > secrets/postgres_password
unset DB_PASSWORD
chmod 600 secrets/postgres_password

read -rsp 'Management API token: ' ADMIN_TOKEN
printf '%s' "$ADMIN_TOKEN" > secrets/management_token
unset ADMIN_TOKEN
chmod 600 secrets/management_token

cp .env.example .env
docker compose --file deploy/compose/compose.yaml up --build
```

`.env.example` 提供基础配置和可选服务的密钥文件路径示例，不包含凭据值。Compose 把两个 Secret 只读挂载给需要的进程；API 入口再以 UID 10001 可读的权限复制到运行时目录。Compose 会等待 PostgreSQL 健康、执行迁移，再启动 API、Worker 和 Web。API 与 Worker 使用同一数据源 allowlist；Worker 需要 PostgreSQL 读写连接以保存采集任务和 Evidence，以及 Prometheus、Loki 的只读数据源凭据。使用 `file:` SecretRef 时须将对应文件只读挂载到 Worker，并在数据源 allowlist 中配置实际主机和端口。首次启动需要拉取镜像并安装依赖，耗时会随网络变化。

- Web：<http://localhost:3000>
- API liveness：<http://localhost:8080/health/live>
- API readiness：<http://localhost:8080/health/ready>
- API 只读领域端点：`/api/v1/reports/{id}`、`/api/v1/evidence/{id}`、`/api/v1/investigations`、`/api/v1/investigations/{id}`、`/api/v1/investigations/{id}/evidence-summary`、`/api/v1/investigations/{id}/agent-activity`、`/api/v1/investigations/{id}/notification-status`、`/api/v1/investigations/{id}/timeline`、`/api/v1/investigations/{id}/diagnosis`、`/api/v1/investigations/{id}/diagnosis/replay`、`/api/v1/investigations/{id}/diagnosis/report`、`/api/v1/deployments/{id}`
- API 数据源映射：<http://localhost:8080/api/v1/data-source-mappings>
- Worker metrics：<http://localhost:8081/metrics>

所有演示端口只绑定回环地址，数据库映射到本机 `15432` 端口。停止服务：

```bash
docker compose --file deploy/compose/compose.yaml down
```

下面的命令会同时删除演示数据库卷及其数据：

```bash
docker compose --file deploy/compose/compose.yaml down --volumes
```

### 可选的正式报告通知

默认关闭。启用后，Worker 为新生成的正式报告按渠道排队，独立进程将服务、严重度、置信等级、首要候选类别、调查和事件标识及工作台链接发往指定群。启用前请确认群成员有权接收这些信息。

1. 按上文准备数据库密码和管理令牌。参考 `.env.example`，在 `.env` 设置 `RELYTHRA_NOTIFICATION_ORIGIN`。本机默认端口可用 `http://127.0.0.1:3000`，链接仅能在运行工作台的设备上打开。可信内网需自行提供有访问控制的 HTTPS 入口，使用私有 IP 字面量和可选端口。不要加路径、末尾斜线、查询参数或凭据。从收件设备验证 `/investigations/<调查 UUID>` 可打开。
2. 飞书设置 `RELYTHRA_FEISHU_TARGET`、`RELYTHRA_FEISHU_KEY_FILE` 和 `RELYTHRA_FEISHU_SIGNING_FILE`。开启机器人签名校验。两个文件分别只放 hook 地址最后一段和独立签名密钥。企业微信设置 `RELYTHRA_WECHAT_WORK_TARGET` 和 `RELYTHRA_WECHAT_WORK_KEY_FILE`，文件只放 URL 中 key 参数的值。密钥文件限制为所有者可读，路径相对于 `deploy/compose/` 或使用绝对路径。不要把完整 URL 或密钥写进环境配置。
3. 每个 TARGET 用固定群别名，例如 `ops-feishu` 和 `ops-wecom`。切换群必须更换别名，防止积压消息误投。以下命令同时启用两个渠道，单渠道只保留对应的覆盖文件。

```bash
docker compose -f deploy/compose/compose.yaml -f deploy/compose/feishu.yaml -f deploy/compose/wechat-work.yaml up -d --build
```

在“正式报告通知”核对各渠道状态。单轮最多尝试三次。超时后群内可能已收到消息，先按消息 ID 核对再重试。关闭渠道时先用启动时的文件组合停止对应通知服务，再移除该渠道覆盖文件重建 Worker。保留队列和历史，详见 [ADR 0018](docs/adr/0018-dual-channel-notifications.md)。

## 示例业务与观测环境

完整演示作为 Compose 叠加环境提供，保留上面的基础启动方式。按 [演示说明](docs/demo.md) 创建独立凭据后运行：

```bash
./scripts/demo.sh up
```

访问 orders `http://127.0.0.1:18090/orders` 与 Grafana `http://127.0.0.1:13001/d/relythra-demo`。包含 orders → inventory → 独立业务 PostgreSQL、Prometheus、Loki、Alloy、node_exporter 和 cAdvisor；观测查询使用独立只读 Token，Loki 固定查询支持网关白名单中的 POST `query_range`，请求体上限 16 KiB。`make demo-smoke` 在隔离项目验证告警与恢复通知、Worker 自动采集的指标/日志/Runtime Evidence、DeploymentEvent、受控 GitHub fixture、慢 SQL 固定规则候选及恢复与隔离行为。`make demo-smoke-repeat` 顺序执行干净环境、持久卷初始化与既有卷复跑三轮完整验收，任一次失败即停止并保留诊断产物。CI 并行调度 Backend、Frontend、基础冒烟以及 Runtime、慢 SQL、内存增长、错误配置各自的干净环境和持久卷验收，共十一个任务。`Compose smoke` 等待全部结果，仅在全部成功后通过。每个场景的持久卷初始化与复跑保持顺序，默认本地入口继续执行全部场景。使用 `make slow-sql-e2e` 可单独执行三轮慢 SQL 验收，在清理前自动打开报告路径、点击候选证据并保存截图。需 Node.js 24、Chrome 和支持 Linux 观测挂载的 Docker 环境。完整端口、卷、资源限制、cgroup 身份缺口及安全清理见 [docs/demo.md](docs/demo.md)。

在专用本地 Docker 引擎执行 `make fault-smoke`，可以独立验证慢 SQL、受控内存增长及错误配置的发布和恢复。Inventory 的 `DEMO_STOCK_TIMEOUT` 默认 2 秒，非法时长会使库存请求返回 503。前置条件、场景选择和报告见[独立故障发布演练](docs/demo.md#独立故障发布演练)。

要验证内存增长从部署登记到告警恢复的完整流程，先在干净检出执行 `make web-install`，再运行 `python3 -B scripts/demo_drill.py --scenario memory-growth --volumes clean`。脚本用真实 Grafana 告警驱动 Worker，核对工作集、健康对照、报告引用和 Chrome 工作台。增长信号不能证明泄漏或发布因果。持久卷复跑和资源限制见[内存增长诊断演练](docs/demo.md#内存增长诊断演练)。

同一环境下单独执行 `python3 -B scripts/demo_drill.py --scenario invalid-config --volumes clean`，可对比健康流量与非法超时配置引起的 503。演练会在故障发布之后重新部署健康副本。报告应能引用出错容器的配置日志，缺少匹配的变更证据时仍显示“触发变更 · 未知”。复跑与证据核对见[错误配置诊断演练](docs/demo.md#错误配置诊断演练)。

配置专用 PostgreSQL 测试库的 `RELYTHRA_TEST_DATABASE_URL` 后，执行 `make control-eval` 可验证健康发布、宿主机压力和多部署场景。详见[发布归因对照评测](docs/demo.md#发布归因对照评测)。

用 `make evaluation` 对当前已提交版本运行 [v0/v1 固定集评测](test/evaluation/README.md)，查看逐轮证据和未命中样本。发布验收另跑 `make evaluation-gate`。评测使用合成观测和本地确定性排序器。[当前计分口径](test/evaluation/README.md#最终输出与证据分析)只计候选明确给出的机制和实体。证据完整也可能未命中，报告模式成功不能替代发布门禁。

## 数据库迁移

迁移通过独立命令执行，API 启动时不会自动修改 schema：

```bash
docker compose --file deploy/compose/compose.yaml run --rm migrate status
docker compose --file deploy/compose/compose.yaml run --rm migrate up
docker compose --file deploy/compose/compose.yaml run --rm migrate down
```

`000001_baseline.sql` 建立迁移基线，`000002_domain_model.sql` 创建核心领域表，`000003_security_audit.sql` 创建只允许追加的安全审计表，`000004_datasource_mapping_constraints.sql` 增加映射乐观锁和唯一约束，`000005_diagnosis_case_evaluation_separation.sql` 将评测真值与运行时数据隔离，`000006_deployment_event_ingestion.sql` 增加部署状态版本/来源一致性、不可变变更历史和短期签名重放登记，`000007_grafana_alert_ingestion.sql` 增加告警指纹版本、Alert-Incident 关联、投递历史和重映射版本。迁移共同提供 UUID 主键、UTC 时间、幂等唯一约束、外键、索引、状态机和历史保护。

升级诊断服务时先排空旧 Worker，执行迁移 `000014_rule_reports.sql`，再依次更新 API、Worker 和工作台。已有规则报告时禁止降级删除该列，保留数据库并前滚修复。混用旧 Worker 可能因来源版本不匹配导致任务无法完成，详见 [ADR 0014](docs/adr/0014-rule-reports.md)。

`down` 会回滚一个版本，执行前应确认影响。领域迁移的 `down` 会删除领域表和其中的数据，只允许用于隔离的本地或测试环境。API 启动不会自动迁移。

上述领域读取端点返回统一请求 ID 和错误包络。数据库为空或资源不存在时返回 `404`，路径 ID 非法时在查询数据库前返回 `400`。资源接入仍使用专用部署与告警入口，读取不会创建资源或触发采集。

## 只读 Agent 执行与审计

首次部署这一版时先排空旧 Worker，执行迁移 `000015_agent_execution.sql`，再更新 API 与 Worker。调查使用 60 秒租约，每 20 秒续租，首次领取后最多运行 15 分钟。一次调查最多领取 5 次、执行 40 次只读工具调用，采集上限为 100 条证据。拒绝任意查询和付费模型调用。终态不重开。

按 [ADR 0015](docs/adr/0015-agent-execution.md) 检查工具参数、调用耗时、失败码、证据归属和回退条件。Worker 的 `/metrics` 提供五分钟状态转换和调用结果统计。演示环境中使用 `promtool check config deploy/demo/prometheus.yaml` 校验告警规则。审计不可用时先检查数据库和迁移版本，避免反复重放告警。

配置独立的 `RELYTHRA_TEST_DATABASE_URL` 后运行 `go test -race -count=1 ./internal/worker ./internal/store ./migrations`，覆盖过期重领、旧租约隔离、取消、审计、预算和迁移。该命令会在临时 schema 中写入夹具和验证回退，禁止指向共享库。

## 可选的模型候选

默认使用确定性规则。需要模型参与同等级候选排序时，仅为 Worker 配置经批准、禁止付费路由的 HTTPS 网关。网关需支持固定的 `POST /v1/chat/completions`、Bearer 认证和严格 JSON Schema，端口为 443。网关可以接触调查 UUID、观测时间和证据关联，启用前应确认网络出口、费用和留存策略。不要将真实令牌放进环境示例或命令行。

在已有 Compose 配置上设置 `RELYTHRA_MODEL_HOST`（纯主机名）、`RELYTHRA_MODEL_NAME`（固定版本模型标识）和 `RELYTHRA_MODEL_TOKEN_FILE`（本地未跟踪文件的绝对路径），然后执行以下命令。

```sh
docker compose -f deploy/compose/compose.yaml -f deploy/compose/model.yaml config --quiet
docker compose -f deploy/compose/compose.yaml -f deploy/compose/model.yaml up -d --build worker
```

直接运行进程时使用 `RELYTHRA_MODEL_TOKEN_REF`（`file:/绝对路径` 或 `env:变量名`）替代文件路径变量。三项必须同时提供或全部省略。只发送固定字段和不可信词表摘要，模型无工具权限。每次调查最多推理一次。报告的 `model_review` 记录建议与拒绝原因，模型失败时调查终态为 `INSUFFICIENT_EVIDENCE`，规则证据仍可重放。移除覆盖文件并用基础配置重建 Worker 即可关闭。先升级 API 再启用，保留新版 API 以读取历史报告。参数、预算、SQL 和重放限制见 [ADR 0016](docs/adr/0016-model-candidates.md)。

## 数据源映射管理 API

管理 API 使用单个 Bearer Token，必须在启动时同时配置：

- `RELYTHRA_ADMIN_TOKEN_REF`：只接受 `env:NAME` 或 `file:/absolute/path`。
- `RELYTHRA_DATASOURCE_ALLOWED_HOSTS`：逗号分隔的精确主机 allowlist。
- `RELYTHRA_DATASOURCE_ALLOWED_PORTS`：逗号分隔的端口 allowlist。
- `RELYTHRA_DATASOURCE_ALLOW_HTTP`：显式允许明文 HTTP，默认 `false`。
- `RELYTHRA_DATASOURCE_ALLOW_PRIVATE`：显式允许私有 DNS 地址，默认 `false`。

Token 或 allowlist 缺失时管理路由返回 `503 management_unavailable`。该 Token 是可信内网的单管理员能力，不是 RBAC、SSO 或多租户授权；演示端口只绑定回环地址，不能据此公网部署。

管理端点：

| 方法与路径 | 行为 |
| --- | --- |
| `GET /api/v1/data-source-mappings` | 游标分页列出活动映射，可按 Project、Service 和 Environment 过滤 |
| `POST /api/v1/data-source-mappings` | 创建映射；不完整 Compose 标签或模板可作为草稿保存 |
| `GET /api/v1/data-source-mappings/{id}` | 读取映射，只返回 Secret 配置状态 |
| `PUT /api/v1/data-source-mappings/{id}` | 使用 `expected_version` 乐观更新 |
| `DELETE /api/v1/data-source-mappings/{id}?expected_version=N` | 软删除映射 |
| `POST /api/v1/data-source-mappings/{id}/validate` | 返回结构化配置问题 |
| `POST /api/v1/data-source-mappings/{id}/queries` | 解析固定模板并返回有界查询计划 |
| `POST /api/v1/data-source-mappings/{id}/connection-test` | 执行固定路径、只读连接测试 |
| `POST /api/v1/data-source-mappings/{id}/connection-test-at-version?expected_version=N` | 仅测试指定版本的活动映射，使用空请求体 |

从列表选定目标后，请将该行的 `id` 和 `version` 传给 `connection-test-at-version`。只接受一个正整数 `expected_version`，格式错误、重复或附加参数返回 `422 validation_failed`。版本与当前映射不符时返回 `409 stale_version`，不发起连接。映射已删除或旧服务不支持此操作时返回 `404`。请重新查询并核对目标，不要自动回退到不带版本的 `connection-test`。版本匹配时使用同一次读取的配置快照，不会锁住并发更新，也不固定外部凭据的值。

创建 Prometheus 映射示例：

```bash
curl --fail \
  --header "Authorization: Bearer $(cat secrets/management_token)" \
  --header 'Content-Type: application/json' \
  --data '{
    "project_id": "10000000-0000-4000-8000-000000000001",
    "service_id": "10000000-0000-4000-8000-000000000002",
    "environment": "prod",
    "source_type": "PROMETHEUS",
    "public_settings": {"endpoint": "https://metrics.example.com"},
    "template_ids": ["prometheus.service.latency.v1"],
    "secret_ref": "env:PROMETHEUS_READ_TOKEN"
  }' \
  http://127.0.0.1:8080/api/v1/data-source-mappings
```

API 不接受原始 PromQL、LogQL、SQL、shell、任意 Header 或任意 HTTP method。连接测试使用固定路径：GitHub `/repos/{owner}/{repo}`、Grafana `/api/health`、Prometheus `/api/v1/status/buildinfo`、Loki `/loki/api/v1/status/buildinfo` 和 Compose 运行时 `/-/ready`。Kubernetes 映射可以保存，但 v1 校验和连接测试返回 `unsupported_runtime`。

主要错误语义：

- `401 unauthorized`：Bearer Token 缺失或错误。
- `503 management_unavailable`：管理 Token 或 allowlist 未配置，或连接测试依赖不可用。
- `422 validation_failed` / `invalid_request`：字段、模板、时间窗、标签或请求体无效。
- `409 stale_version`：映射已被其他请求更新或删除。
- `422 policy_rejected`：协议、主机、端口、DNS/IP 或重定向策略拒绝。
- `504 connection_timeout`、`502 network_error` / `tls_error` / `remote_unavailable` / `invalid_response`：连接测试失败类别。

所有管理拒绝和操作都写入不可变审计。审计只记录来源类型、模板 ID、错误码、耗时和对象 ID，不记录 Endpoint、SecretRef、Authorization 或响应正文。CRUD 数据库写与最终审计写不在同一事务中；若数据写已提交而审计写失败，API 返回 `internal_error`，部署方需通过请求 ID 和数据库记录核查。

## DeploymentEvent 接入

部署回调使用独立的 `RELYTHRA_DEPLOYMENT_WEBHOOK_SECRET_REF` 和 `RELYTHRA_DEPLOYMENT_WEBHOOK_SOURCE`，签名头为 `X-Relythra-Timestamp` 与 `X-Relythra-Signature`。签名采用 HMAC-SHA256，覆盖 Unix 秒时间戳和原始 JSON body；服务端只接受与当前时间相差不超过 5 分钟的签名。同一签名只接受一次，数据库仅暂存其 SHA-256 摘要至签名过期；部署来源 ID 的事件幂等仍允许 CI 对同一部署使用新时间戳重签重试。

| 方法与路径 | 行为 |
| --- | --- |
| `POST /api/v1/deployment-events/webhook` | 验证签名与来源后接收 CI/CD 事件；重复签名返回 `409 replayed_signature` |
| `POST /api/v1/deployment-events` | 使用管理 Bearer Token 人工登记部署事实，可显式设置 `register_release=true` 同时登记版本 |
| `PATCH /api/v1/deployment-events/{id}` | 使用期望版本和修正理由登记人工修正，并追加变更历史 |
| `GET /api/v1/deployment-events/candidates` | 按指定窗口查询，按开始时间和 ID 升序返回至多 100 条。即使 `limit=1`，有多个匹配时仍返回 `AMBIGUOUS` |

人工路由使用已配置的单管理员 Token；management actor 是受信任配置标识，不构成多用户身份认证。部署来源回调不会触发部署、回滚或其他运维写操作。Webhook SecretRef 必须由 API 进程通过 `env:NAME` 或 `file:/absolute/path` 读取；不得写入 `.env`、请求体或日志。完整签名、状态转移、审计和回滚边界见 [Issue #8 实施计划](docs/plans/issue-8-deployment-events.md) 与 [ADR 0007](docs/adr/0007-deployment-event-ingestion.md)。

## Grafana 告警接入

配置专用 `RELYTHRA_GRAFANA_WEBHOOK_SECRET_REF` 后，Grafana 通用 Webhook contact point 向 `POST /api/v1/alerts/grafana` 发送 JSON，并附带 `X-Relythra-Timestamp`、`X-Relythra-Signature` 两个由发送端按 HMAC-SHA256 规则生成的 Header。Grafana 原生签名使用 `timestamp:body` 的 HMAC-SHA256 十六进制值，兼容原有 `timestamp.body` 与 `sha256=` 前缀格式。必须启用时间戳 Header，验证窗口为 ±5 分钟；重复签名、超大 body、非法 schema 均在业务写入前拒绝。Webhook 支持最多 100 条 alert，标签、annotation、`values` 数量与字段长度均有限制。告警时间统一按 UTC 比较，同时保留来源 RFC3339 时间文本和时区偏移。

默认 Grafana JSON 的 `title`、`message`、`state`、`appVersion` 和逐条 alert 的 `ruleUID` 元数据有长度上限，未知字段继续拒绝。告警来源链接要求 HTTPS，本地演示额外允许 `http://127.0.0.1` 和 `http://[::1]` 的字面回环地址，接收端仅保存来源引用。

告警通过 `project`、`service`、`env` 标签精确匹配 Project slug、Service slug 和环境。缺少/不匹配 Service 或环境时会记录待映射 Alert/Incident，不猜测服务、不创建 Investigation，也不启动 Agent。缺少有效 Project slug 时返回 `422 needs_mapping`，不写入业务对象。缺失 fingerprint 时使用排序标签和告警开始时间派生版本化 SHA-256 指纹。

相同 fingerprint 在 ±5 分钟窗口中复用 Alert、Incident 和 Investigation；每次接收仍会保留一条经过脱敏的 `alert_deliveries`。resolved 通知更新既有 Alert/Incident，不重新开启诊断。工作台通过 `GET /api/v1/alerts/pending` 和 `POST /api/v1/alerts/{id}/confirm-mapping` 完成首次映射，须核对事件 ID 和当前版本。原有重映射接口 `POST /api/v1/alerts/{id}/remap` 继续可用，必须提供 `expected_version`、`service_id` 和 `environment`，并写入管理审计。服务名只接受精确 slug，不能按展示名模糊推断。更详细的边界见 [Issue #9 实施计划](docs/plans/issue-9-grafana-webhook.md) 与 [ADR 0008](docs/adr/0008-grafana-alert-ingestion.md)。

### 部署匹配窗口

API 从已保存的告警开始时间向前查找 `RELYTHRA_DEPLOYMENT_LOOKBACK`、向后查找 `RELYTHRA_DEPLOYMENT_LOOKAHEAD`，默认各 `30m`。例如在 Compose 的 `.env` 中设置前者为 `45m`、后者为 `15m`，重建 API 容器后，12:00 的告警将匹配与 11:15 至 12:15 相交的同项目、服务和环境的部署。两端均包含，缺结束时间的部署按开始时刻判断。两项须为正整数秒的 Go 时长，合计最多 24 小时，配置无效时 API 拒绝启动。

接收告警、人工重映射和重新调查执行匹配时，优先选取开始时间最新的 100 个部署，同一开始时间按 UUID 升序取舍。告警结果和调查时间线的 `deployment_match` 提供 UTC 起止时间（`start`、`end`）、匹配总数（`total`）、选中数（`selected`）与是否截断（`truncated`）。管理查询也返回这组字段，使用调用方指定的窗口和条数上限。

工作台“部署候选”分别显示最近一次匹配和历史快照。窗口缩短或部署修订后，快照数可能与选中数不同。旧调查缺少匹配记录时，匹配总数及截断状态未知。升级前先执行迁移 `000017`，按 [ADR 0008](docs/adr/0008-grafana-alert-ingestion.md) 协调 API 和 Worker 版本。

## 本地检查

安装依赖并运行与 CI 相同的检查：

```bash
make web-install
make fmt-check vet test build web-check
make web-browser
```

最后一步需要在标准路径安装 Google Chrome。先运行 `make web-check` 构建 `web/dist`，再用 `make web-browser` 验证该目录中的静态文件。修改前端后请重新构建。CI 的 `Frontend` 任务在构建后复用 runner 的 Chrome。日常 `make check` 保持原有范围，不要求安装浏览器。

浏览器用例在 1280 和 320 像素宽度下验证服务筛选、按版本测试连接、登记合成发布、工具观测跳转、键盘打开报告、JSON 导出、证据读取失败后的局部重试、ECharts 渲染和按容器筛选时间线。Node.js 自带的测试运行器配合 `playwright-core` 驱动 Chrome。Vitest 的 jsdom 环境无法验证实际排版和浏览器原生表单校验。测试只提供构建文件和固定的模拟响应，拦截其他页面请求，无需运行 API 或数据库。真实采集与跨服务连通性仍由 Compose 冒烟验证。

也可以分别使用 `make fmt`、`make test`、`make build` 和 `make web-check`。前端开发服务器通过以下命令启动，默认监听 Vite 输出中的地址，并将 `/health` 代理到本机 `8080`：

```bash
npm --prefix web run dev
```

前端开发页需要可访问的 API；直接运行 Go API 时，必须通过 `RELYTHRA_DATABASE_URL`、`RELYTHRA_DATABASE_URL_REF` 或 `RELYTHRA_DATABASE_PASSWORD_REF` 提供 PostgreSQL 连接配置。不要把包含真实凭据的连接串写入仓库。

`make test` 在没有测试数据库时会跳过真实 PostgreSQL 用例。需要验证迁移和事务仓储时，显式提供隔离测试库：

```bash
RELYTHRA_TEST_DATABASE_URL='postgres://user@127.0.0.1:5432/relythra?sslmode=disable' \
  go test ./internal/store ./internal/security/audit ./migrations -count=1
```

### 诊断置信等级回归

`make test` 已包含以下两项检查。单独运行时无需数据库。

```bash
go test -count=1 ./internal/diagnosis -run '^Test(EvaluateProofsConfidenceMatrix|AnalyzeConfidenceGolden)$'
```

- `TestEvaluateProofsConfidenceMatrix` 为四类故障分别列出证明项和证据来源，逐项验证缺失、反证和错误来源。宿主机 `HIGH` 用例直接提供已完成的代码排查结果，只验证证明引擎。自动诊断的同版本再次部署路径由下方入库测试覆盖。
- `TestAnalyzeConfidenceGolden` 在同一次调查中重放四类信号。配置变更与重复报错匹配，配置候选为 `HIGH`。慢 SQL 遇到流量突增反证，保留 `MEDIUM`。内存增长和 OOM 估算同源，只能支持 `LOW`。宿主机压力与配置候选竞争，返回 `INCONCLUSIVE`。颠倒证据顺序后，完整诊断 JSON 应保持一致。

调整规则或证明策略时，请对照产品提案的证据矩阵复核[固定预期](internal/diagnosis/testdata/confidence.golden)中的版本、候选顺序、证明项、原因和证据引用。在 PR 中说明每项预期变化的依据。测试不会自动刷新该文件。

四类入库场景还会保留各自的高置信报告，重新读取正式报告并复算，核对每个证明项的支持引用、独立来源数量和反证。要复查这些结果，请将 `RELYTHRA_TEST_DATABASE_URL` 指向独立的 PostgreSQL 测试库。以下检查使用受控来源数据，不连接真实监控系统。未设置数据库地址时，测试会跳过。

```bash
: "${RELYTHRA_TEST_DATABASE_URL:?请先指定独立测试库}"
go test -count=1 -v ./internal/api -run '^Test(PersistedSlowQueryControls|PersistedConfigurationDependencyChecks|DiagnosisFromPersistedMemoryControl|DiagnosisPersistedHostOOM)$'
```

| 故障方向 | 入库回放 | 重点核对 |
| --- | --- | --- |
| 慢 SQL | `TestPersistedSlowQueryControls` | 宿主机对照完整、探测失败与采集缺口 |
| 内存增长 | `TestDiagnosisFromPersistedMemoryControl` | 完整对照支持 `HIGH`，仅缺就绪抓取时效标记时为 `MEDIUM` |
| 配置错误 | `TestPersistedConfigurationDependencyChecks` | 配置键变更与依赖探测结果 |
| 宿主机压力 | `TestDiagnosisPersistedHostOOM` | 同版本再次部署及同时出现配置错误信号的情形 |

## 完整冒烟

CI 同时执行基础冒烟、四条演示链和四条诊断演练。诊断演练单独保存回执和截图。Runtime 与慢 SQL 演示链在上传前核对报告与快照，缺少轮次或既有卷调查引用不一致会导致任务失败。要核对一次运行的四份产物、六份报告及各任务耗时，见[核验并行验收产物](docs/demo.md#核验并行验收产物)。

冒烟使用独立 Compose 项目与端口 `18080`、`18081`、`13000`、`15432`，会构建镜像、从空卷迁移、重复执行迁移，并检查领域表、索引、幂等约束、非法状态回滚、数据源映射版本与软删除、SecretRef、管理认证、固定模板计划、审计脱敏、报告关联、只读 API、Worker 和 Web：

```bash
RELYTHRA_POSTGRES_PASSWORD_FILE=/absolute/path/to/local-password ./scripts/smoke.sh
```

脚本退出时自动删除其容器和数据库卷。CI 兼容入口 `RELYTHRA_POSTGRES_PASSWORD=ci-only-not-secret ./scripts/smoke.sh` 会创建临时只读密码文件和管理 Token 文件，并在退出时删除。若已有服务占用上述端口，可通过 `RELYTHRA_API_PORT`、`RELYTHRA_WORKER_PORT`、`RELYTHRA_WEB_PORT` 和 `RELYTHRA_POSTGRES_PORT` 覆盖。

仅校验 Compose 渲染结果时运行：

```bash
RELYTHRA_POSTGRES_PASSWORD_FILE=/absolute/path/to/local-password \
  RELYTHRA_MANAGEMENT_TOKEN_FILE=/absolute/path/to/local-management-token \
  docker compose --file deploy/compose/compose.yaml config --quiet
```

## 故障排查

- Web 显示 `API is not ready`：检查 API 容器日志与 PostgreSQL 健康状态。readiness 失败时 liveness 仍应成功。
- 迁移失败：查看一次性 `migrate` 容器日志；依赖未满足时 API 不会启动。
- 端口冲突：在 `.env` 中修改对应的 `RELYTHRA_*_PORT`。
- 依赖或镜像下载失败：先恢复网络，再重新执行相同命令；缓存不是构建成功的必要条件。

## 仓库边界

当前仓库已完成 Issue #2 的工程骨架、Issue #3 的领域持久化契约、Issue #5 的安全数据边界、Issue #4 的数据源映射管理、Issue #7 的诊断评测案例契约、Issue #8 的部署事件接入，以及 Issue #9 的 Grafana 告警接入：Go API 与 Worker、React 健康状态页、PostgreSQL 领域与不可变审计迁移、受签名保护的部署与告警 Webhook、告警去重/Incident/Investigation 创建、人工告警重映射、部署候选查询、只读追溯 API、SecretRef、脱敏、Prompt allowlist、固定查询模板、受限连接测试、Docker Compose 和 CI。Worker 消费 PostgreSQL 持久化采集任务，并对精确映射的 Prometheus、Loki 固定模板执行有界只读查询。Runtime 采集复用同作用域的 Prometheus/Loki 映射，并要求 Runtime 与底层映射授权完整固定模板包；缺少依赖时记录结构化缺口。GitHub Worker 仅在映射授权完整固定模板包且 Investigation 关联有效 DeploymentEvent 候选时，按候选 Commit SHA 执行有界只读采集并持久化证据；缺候选、查询失败或候选超限时写入结构化 Evidence 缺口。Worker 在调查完成时，按慢 SQL、内存增长、配置错误和宿主机资源压力的证明项评级，保存可复算的规则报告。慢 SQL 演示使用受控 GitHub API fixture，可从告警追溯到实际部署、Diff 和候选引用，并用 Chrome 验证空卷及已有卷上的调查页面。Worker 已按有界只读 Agent 状态机执行固定采集。可选模型只能在证明约束下参与候选排序，工作台支持执行追溯、映射检查和人工发布登记，飞书和企业微信报告通知可单独或同时启用，默认关闭。本项目用于演示和验证。

- `cmd/`：API、Worker 和迁移进程入口。
- `internal/`：Go 领域模型、事务仓储、HTTP 契约、配置、健康检查与 Worker 能力。
- `web/`：React/TypeScript 工作台与前端测试。
- `migrations/`：嵌入式、版本化 PostgreSQL 迁移。
- `deploy/`：Compose 和镜像构建配置。
- `test/fixtures/`：后续跨服务测试夹具及其说明。
- `docs/adr/`：架构决策，见 [ADR 0001](docs/adr/0001-repository-baseline.md)、[ADR 0002](docs/adr/0002-domain-persistence.md)、[ADR 0003](docs/adr/0003-security-data-boundary.md)、[ADR 0004](docs/adr/0004-datasource-mapping-boundary.md) 和 [ADR 0007](docs/adr/0007-deployment-event-ingestion.md)。
- `docs/security/`：威胁模型、控制与剩余风险，见 [安全威胁模型](docs/security/threat-model.md)。
- `scripts/smoke.sh`：真实服务端到端冒烟；领域夹具与断言位于 `scripts/smoke_domain.sql`。

Worker 的 Loki 自动采集每个模板最多读取一页、20 条日志，固定使用调查服务与环境筛选和 `backward` 顺序，不跟随分页游标。查询取告警前五分钟至当前采集时刻，已恢复告警最多延伸到恢复后五分钟；超过两小时则只采集最近两小时并标记 `PARTIAL`。连接器响应上限为 4 MiB，内部最多处理 1000 条；保存前同时限制原始与脱敏 JSON 为 32 KiB，超限时缩短日志前缀并记录警告，保证 Evidence 的 64 KiB 边界。分页、警告、时间偏差或日志截断均保留部分采集语义；成功空结果按现有契约保存为 `MISSING`。查询失败保存稳定原因的缺口并重试，其他可用模板继续采集；Evidence 保存失败时保留任务重试状态。未装配 Loki 连接器的自定义 Worker 调用仍保存明确的未支持缺口。慢 SQL 演示已覆盖自动 Loki 采集、诊断候选和部署时间线；Issue #16 继续跟踪 GitHub Evidence 集成、重复运行和已有卷验收。Compose smoke 使用受控 GitHub API fixture，不依赖公网 GitHub。

## 配置与数据边界

`.env.example` 只包含非敏感配置和 Secret 引用示例，`.env`、`secrets/` 被 Git 忽略。数据库、管理 API 和后续连接器通过 SecretRef 或 Secret 文件注入；不得提交真实密码、Token、私钥或含凭据的连接串。日志、API、审计和模型 Prompt 使用统一脱敏，无法安全处理时拒绝外发。

凭据轮换时先撤销旧值，再替换 Secret 文件或环境变量并重启使用它的进程；仅替换文件但保留旧凭据有效不构成完成处置。安全问题请按 [SECURITY.md](SECURITY.md) 的私密流程报告。

诊断系统不自动回滚、重启或扩容。当前已实现单管理员 Token、部署与 Grafana Webhook 签名/重放防护、数据源 allowlist、DNS/IP 锁定、零重定向、固定路径连接测试、以及 Worker 对已映射 Prometheus、Loki 固定模板的真实只读查询和 Evidence 持久化；完整 Runtime 映射授权后 Worker 可执行有界只读 Runtime 采集并持久化 Evidence；GitHub Worker 可按关联 DeploymentEvent 采集代码证据，Compose smoke 通过受控 API fixture 验证 Commit/PR/Diff/依赖 Evidence，不访问公网 GitHub。尚未实现多租户 RBAC、Kubernetes 诊断和公网访问控制。生产数据库角色隔离、通用数据保留期和外部审计留存仍需后续设计。健康检查只反映进程与数据库连通性，不代表业务诊断已经可用。
