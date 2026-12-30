# 只读安全与故障验收

本页前半部分为一次性本地演示。[专用测试群投递](#专用测试群投递)需要独立授权和隔离环境。运行入口和端口见 [README](../../README.md#空卷安全验收)。本地演示不需要真实账号、模型网关、群机器人、宿主机 Docker Socket 或手工造数。演示所用的临时密钥由脚本生成并随临时目录清理。不要把真实凭据放进测试目录。

## 隔离和检查

1. Compose 先渲染配置，核对仅 loopback 发布、只读挂载、拒绝特权和宿主机网络、密钥授权范围及 Viewer 角色。工作台的调查链接是定位符，知道链接即可访问演示数据。禁止公网端口转发和公开隧道。生产前需要独立的访问控制与受信网络。通知只允许本机或 HTTPS 私网 IP，公共域名和公网地址应被拒绝。
2. 真实 Orders → Inventory → PostgreSQL 产生慢查询，Grafana 发送签名告警。使用本次提交登记实际部署，通过隔离 GitHub API 夹具查提交和 Diff。Worker 查询指标、日志和运行时证据，生成候选及正式报告。恢复后核对 RESOLVED、基线延迟和重启后的健康状态。
3. 只有验收叠加层使用内部网络上的 TLS 接收端。三个测试域名映射只在相应容器内生效。临时证书仅挂载给测试进程，未关闭 TLS 主机检查。机器人只能访问内部网络。接收端检查模型授权、飞书签名、渠道路径和工作台链接，禁止记录 URL、正文和凭据。模型返回 503，核对报告降级。企业微信成功，飞书首次拒绝。未认证重试被拒绝，认证后仅重试飞书，保持消息 ID。Playwright 打开调查和证据后仅截取诊断区和通知状态区。
4. 再登记一条测试部署，暂时停止观测网关，提交错误签名、正确签名、原包重放和独立签名的同一告警。分别要求 HTTP 401、201、409、200。两次合法接收共用调查。运行时采集永久失败时核对 FAILED、两次部署和缺失证据，并确认没有正式报告。恢复网关后再用缺少映射的 Orders 触发独立调查，要求 INCONCLUSIVE、无候选且标出缺失来源。最后检查日志和快照中没有本次凭据。

## 权限证据和反例

| 边界 | 检查与失败条件 |
| --- | --- |
| GitHub | 仅本地 GET 夹具，无真实 Token，按已登记 SHA 验证提交及变更。外部仓库上线前只授权所选仓库内容读取，须另核实际账号。 |
| Grafana | 匿名 Viewer 可读演示仪表盘，写仪表盘须返回 401/403。管理密码仅供初始化和验收进程核对告警规则。 |
| Prometheus、Loki、Runtime | 无令牌读取返回 401。网关拒绝删除、重载、写日志和未登记查询。真实抓取含内核及 cgroup 指标。cAdvisor 只读 raw cgroup，无法据此证明容器身份或退出原因。 |
| 业务数据库 | 演示读账号只能读取指定库存，核对授权和控制库隔离，并实际断库和恢复。控制库含任务和审计写入，不能当作数据源只读证明。 |
| SSRF、DNS 和不可信输入 | `go test -count=1 ./internal/security/... ./internal/api ./internal/evidence ./internal/diagnosissnapshot ./internal/notify ./test/evaluation` 覆盖混合解析、逐次 DNS 校验、固定拨号、禁止重定向、非法配置、恶意日志和 Diff、评测答案隔离、输出脱敏和公网深链拒绝。完整数据库用例须按 CI 提供独立 PostgreSQL 测试库。 |

## 复核与清理

成功目录含 `report.json`、`report.md`、`images.txt`、调查快照和截图，以及 `security.json` 的请求 ID、报告 ID、模型降级原因、投递回执与中断调查。用 `python3 -B scripts/demo_matrix.py job "$RELYTHRA_DEMO_ARTIFACT_DIR" slow-sql clean "$(git rev-parse HEAD)"` 校验单轮产物。CI 复用空卷 slow-sql 作业，保留三天。通知成功仅指测试接收端确认，未验证真实供应商或已读。

脚本退出时只清理本轮项目和卷。若进程被强杀，按日志核对项目名及 Compose 标签，确认是本次测试资源再清理。保留产物时限制目录访问，只共享检查后的报告。失败诊断不得作为成功证据。

## 专用测试群投递

2026-12-30 在 [064c27b](https://github.com/sunerien/relythra/commit/064c27ba67f1451c0f2cceab0a2eaa2c6e1a2bbf) 单独复验 [#247](https://github.com/sunerien/relythra/issues/247)。发送前已获得两个专用测试群的明确授权，范围为飞书和企业微信各一份合成报告，每群最多三次尝试。未使用生产群。以下结果与上面的本地 TLS 接收端分开记录。

| 渠道 | 供应商回执与持久化状态 | 浏览器复核 |
| --- | --- | --- |
| 飞书 | 签名请求首次成功，`SENT`，尝试 1 次 | 调查页显示飞书已发送，第 1 次尝试 |
| 企业微信 | 首次成功，`SENT`，尝试 1 次 | 同一调查页显示企业微信已发送，第 1 次尝试 |

两次投递均由原版 `relythra-notifier` 完成。停止发送进程后，在同一台 Mac 的 Chrome 打开回环链接并展开通知区。再次查询独立库，得到一份报告、两个不同的消息 ID、两条 `notification.sent` 审计事件，无待发或发送中记录。

收件人逐群核对了消息 ID，确认**每群各收到一条**，两个链接均可从群消息直接打开同一条调查。本次仅验证这两个测试群和同机访问，不代表所有成员已读，也不验证跨设备可达性。

### 复核方法

1. **本地反例**。使用独立 PostgreSQL 测试库执行以下命令，无需机器人密钥。确认十项测试全部通过，尤其是 `TestDualNotificationLifecycle` 和 `TestNotificationStatusByInvestigation` 未跳过。

   ```bash
   : "${RELYTHRA_TEST_DATABASE_URL:?请指定独立测试库}"
   go test -count=1 -v ./internal/notify ./internal/api ./internal/store \
     -run '^(TestWire|TestDeliveryFailures|TestBoundaries|TestBotConfigurationAndRedaction|TestDispatch|TestTargets|Test.*Notification.*)$'
   ```

   本轮十项均通过。模拟超时与租约过期后，重试保持原消息 ID，第三次失败后停止自动排队。重复领取和迟到回执均不能覆盖有效结果，并发手动重试只接受一次。损坏的内容记为 `FAILED`，已完成的调查保持不变。未对真实群注入故障。

2. **重新投递前**。每轮单独获得群范围和发送上限的授权。按 [README](../../README.md#可选的正式报告通知) 配置专用机器人和仅本机可访问的工作台。使用空库和独立目标别名，先保持两个发送进程停止。本轮通过临时 `go test -overlay` 文件复用 [双渠道夹具](../../internal/store/notification_delivery_test.go)，在保存一份 `INFO` 合成报告后结束，跳过后续模拟领取和失败注入。确认每个目标仅有一条待发记录，核对服务标记和调查链接，再分别启动对应的单渠道进程。不要把真实凭据交给 CI 或 `make security-acceptance`。
3. **收件复核**。两个渠道达到终态后停止发送进程。收件人在各群按消息 ID 核对条数，并从各自消息打开链接，核对调查 ID 和通知状态。仅在本机对照，公开记录不含群名、原始回执、标识符、地址或密钥。回环链接只适用于工作台所在设备，演示环境缺少多租户鉴权，禁止公网转发。回执丢失仍可能导致重复，详见 [ADR 0018](../adr/0018-dual-channel-notifications.md)。

## 剩余风险与复查

[原交付记录 #27](https://github.com/sunerien/relythra/issues/27) 保留历史结果。复查期限仍为 2027-01-15 或首次对外部署前，取较早者。任何未处理的高风险问题均阻断发布。

2026-12-29 在 [b00a682](https://github.com/sunerien/relythra/commit/b00a682d1301a154bbb2160d3c7e24eff1e82c80) 单独运行 `make evaluation-gate`，v1 固定集 Top-1 和 Top-3 均为 40/40，四项门禁均通过。旧版 30/40 和按最终输出计分后曾出现的 10/40 均保留在[逐提交复验记录](../verification.md#固定集复验记录)。每个发布候选都要重新运行门禁。离线结果只覆盖合成观测，以下两项仍待实测。

| 负责人 | 待验收项 | 复查要求 |
| --- | --- | --- |
| 评测负责人 | [#248 真实模型](https://github.com/sunerien/relythra/issues/248) | [独立对照](../verification.md#排序与真实环境)未观察到首位净提升。接入前确认供应商、模型版本、数据留存、请求与费用上限。用脱敏输入对比排序、弃答、耗时、费用、异常响应和回退。 |
| 仓库维护者 | [#250 候选镜像与部署环境](https://github.com/sunerien/relythra/issues/250) | 锁定获批提交和目标架构，记录镜像摘要、SBOM、来源、扫描结果和风险责任人。在隔离的类目标环境验证空卷启动、迁移、只读边界和回滚，记录能否发布。 |

真实账号启用前逐项核对最小只读授权、出站限制和凭据轮换。测试数据库和观测栈只处理合成数据，禁止复用为生产部署。
