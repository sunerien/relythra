# ADR 0018　正式报告的飞书与企业微信通知

维护者在 [Issue 21](https://github.com/sunerien/relythra/issues/21) 确认首期同时支持两个渠道，取代[产品提案](https://github.com/sunerien/relythra/issues/1) 中该项二选一的范围。技术方案随本 PR 提交人工安全评审。

## 为什么分离投递进程

如果 Worker 在保存报告时直接请求群机器人，远端超时会占用诊断租约，数据源进程也会持有出站消息密钥。沿用 PostgreSQL 的 notifications 表作持久队列。默认不配置目标，不启动任何发送进程。每个渠道至多一个群，每个群使用一个独立的 relythra-notifier 进程。两个进程的密钥、轮询和失败预算互相独立，不增加消息中间件。

Worker 仅持有目标别名。所有副本必须配置相同的目标集合。新增正式报告和每个目标的待发记录在同一事务提交，数据库写入失败会使本次提交失败。读取、复算、升级和添加渠道都不补发已有报告。投递只在事务提交后发生，渠道拒绝、超时或停机都不会改变报告及调查结果。

## 消息和出站边界

- 核心通过 Notifier.Send 传递固定字段。v1 使用登记的服务 slug、严重度、Incident 与 Investigation UUID、置信等级、首个候选的固定故障名称、消息 UUID 和调查深链。未知候选或不确定结论只提示证据不足。不拼接自由文本、原始日志、Diff、提示词或评测信息。
- [飞书自定义机器人](https://open.feishu.cn/document/client-docs/bot-v3/add-custom-bot?lang=zh-CN)使用独立的 hook 密钥和时间戳签名密钥。[企业微信群机器人](https://developer.work.weixin.qq.com/document/path/91770)使用专属 key。每个进程固定一个 HTTPS 主机和路径，出口仅允许对应的 open.feishu.cn 或 qyapi.weixin.qq.com 的 443 端口。沿用出站地址复核与重定向拦截。请求上限 5 秒，响应最多 8 KiB。
- 仅 HTTP 200 且渠道业务码明确为零才记为 SENT。只保留格式受限、未回显密钥的可选外部消息 ID。失败时仅保存固定原因码。工作台不显示密钥、外部回执、错误详情、目标或待发内容。
- [威胁模型](../security/threat-model.md) 记录授权范围。部署方须在启用前验证群成员、日志策略、工作台路由和访问控制。仅支持可信单用户环境。

## 投递和恢复

1. 进程按渠道、目标别名和消息版本领取到期的 PENDING 记录。行锁使用 SKIP LOCKED。领取后置为 SENDING，提交 30 秒租约，再执行网络请求。每次调度最多 15 秒。
2. 仅未过期的尝试可以写回结果。租约过期记为失败并消耗一次预算，迟到回执不能覆盖后续状态。每次完成同时写入 notification.sent 审计。损坏的待发内容终止本次投递。
3. 每轮最多三次。网络中断、超时、HTTP 408 和 5xx 在 2、4 秒后可重试，HTTP 429 和已识别的业务限流在 30、60 秒后可重试。实际发送时间还取决于队列和轮询。其他拒绝、安全拦截、无效回执不自动重试。
4. 最新尝试为 FAILED 时，管理员可按观察到的版本和序号追加新一轮，沿用原目标与消息 ID。尝试序号持续递增，数据库唯一约束防止并发重复排队。成功排队与 config.changed 审计原子提交，审计对象为 notification_retry。
5. 远端按至少一次语义处理，预算耗尽时可能未送达。远端接收后本地丢失回执可能造成重复，按消息 UUID 核对群记录。不同渠道的消息 ID 不同。

## 部署与回滚

按 [README](../../README.md#可选的正式报告通知) 启用。直接运行二进制时，每个通知进程配置数据库、一个渠道的目标别名、RELYTHRA_NOTIFICATION_ORIGIN 和 RELYTHRA_NOTIFICATION_KEY_REF。飞书还需 RELYTHRA_FEISHU_SIGNING_REF。密钥用独立的 file: 或 env: 引用，不在 Worker、API 或其他渠道中挂载。轮换同一群的密钥后重建对应进程。更换群必须使用新别名。

先应用迁移 000016，再部署应用。旧行缺少 message_id，只供查看。回滚时先用原 Compose 文件组合停止已启用的 notify-feishu 和 notify-wechat-work，再移除相应覆盖文件重建 Worker，按需回退应用版本。保留数据库卷、迁移与历史，存在新投递记录时禁止向下迁移。停机不会撤回已发送消息，重新启用原别名前须核对积压记录和群归属，恢复后进程会继续领取待发任务。
