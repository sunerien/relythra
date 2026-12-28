# 从空库到验收记录

先按 [README 首次启动](../README.md#首次启动)检查基础栈。以下命令均从仓库根目录执行。每次记录 `git rev-parse HEAD`，使用同一提交比较结果。镜像缓存可以复用，业务数据和凭据必须隔离。只在专用开发机或临时 runner 上执行。

## 选对环境

| 目的 | 配置和启动方式 | 数据与清理 |
| --- | --- | --- |
| 持续查看工作台 | [基础 Compose](../README.md#使用-compose-启动) 使用 `deploy/compose/compose.yaml` 和 [.env.example](../.env.example) | 保留控制库卷。普通 `down` 保留数据，附加 `--volumes` 会删除数据 |
| 手动观察 Orders 和 Grafana | [演示启动](demo.md#启动)用 `scripts/demo.sh` 叠加 `demo.yaml`，需额外五个密钥文件 | 使用独立业务库，`./scripts/demo.sh down` 保留卷 |
| 隔离三种故障 | `make fault-smoke` 使用[独立的 evaluation profile](../test/evaluation/faults/compose.yaml) | 每场重建临时项目，不使用工作台或真实群 |
| 核对正式报告和通知 | [空卷安全验收](../README.md#空卷安全验收)自动叠加模型、两路通知和测试接收端 | 随机项目和凭据，自动清卷，保留本轮文件 |

基础栈和演示栈用不同 Compose 文件组合，不能靠设置 `COMPOSE_PROFILES=evaluation` 切换。控制库密码和管理令牌各用单独文件，模板中的相对路径以 `deploy/compose/` 为基准。基础端口由 `RELYTHRA_API_PORT`、`RELYTHRA_WEB_PORT`、`RELYTHRA_WORKER_PORT`、`RELYTHRA_POSTGRES_PORT` 设置。演示额外使用 `DEMO_*_PORT`。手工接入模型或机器人前先看[只读安全边界](security/acceptance.md)，外部服务默认关闭。

## 三类故障

需要 Go 1.26.12+、Python 3.11+、Chrome、本地 Unix socket 的 Linux Docker 引擎和私有 cgroup v2。不要设置 `DOCKER_HOST` 或指向远端引擎。保持构建输入已提交。

```bash
make fault-smoke
```

记下 `Evaluation receipts` 打印的目录。按顺序检查三个 `PASS`，逐一打开同名 JSON、HTML 和 PNG。每轮 `phases` 应为 baseline、fault、recovery，最后检查顶层 `passed` 和 `cleaned`。基线与恢复都要看到数据库就绪、三次库存请求均为 200、库存 42、每次低于 150 ms。故障后脚本重建基线，应用不会自行修复。

| 回执 | 故障期核对 | 反证与结论边界 |
| --- | --- | --- |
| `slow-sql-1.json` | 固定延迟查询，三次请求和对应成功 SQL 各至少 180 ms，累计数据库耗时至少 540 ms | 数据库仍可用。结合查询指纹与时窗，不能仅凭服务变慢断言执行计划退化 |
| `memory-growth-1.json` | 有界保留内存，工作集增加至少 16 MiB，重启后至少回落 16 MiB | 三次请求仍为 200。主动重启不能证明 OOM，也不能定位具体泄漏代码 |
| `invalid-config-1.json` | 非法时长令三次请求均为 503，三条错误只记录键名 | 数据库仍就绪，用配置差异和恢复后成功请求排除持续断库，不能由 503 单独归因 |

这是实测业务演练。三份回执都不含正式 Investigation。要核验诊断、报告和通知，继续执行下一节。单场复验和资源上限见[故障发布演练](demo.md#独立故障发布演练)。

如果装有 jq，可在运行 `make fault-smoke` 前指定空的输出父目录，自动核对三类回执。以下命令会重新跑一轮，只有三个场景都通过且记录了清理时间才返回 `true`。

```bash
(
  set -e
  export RUNNER_TEMP="$(mktemp -d)"
  make fault-smoke
  jq -se '
    length == 3 and
    (map(.case) | sort) == ["inventory-invalid-config","inventory-memory-growth","inventory-slow-sql"] and
    all(.[]; .passed and .cleaned and
      ([.phases[].phase] == ["baseline","fault","recovery"]) and
      all(.phases[]; .passed))
  ' "$RUNNER_TEMP"/relythra-faults-*/*-1.json
)
```

## 正式报告与通知

在已克隆的仓库中执行。需要 Node.js 24、Chrome、支持 `!reset` 的 Compose 和 [README 列出的空闲端口](../README.md#空卷安全验收)。不要提供真实机器人凭据。健康检查通过后还需要等待真实采样和持续告警窗口。

```bash
export RELYTHRA_DEMO_ARTIFACT_DIR="$(mktemp -d)"
make security-acceptance
python3 -B scripts/demo_matrix.py job "$RELYTHRA_DEMO_ARTIFACT_DIR" slow-sql clean "$(git rev-parse HEAD)"
```

预期最后输出 `Verified slow-sql: clean`。保持同一终端，打开该目录中以 `-clean` 结尾的子目录。按以下次序复查。

1. 从 `report.json` 核对源码提交、慢 SQL 调查 ID 和告警状态。时间线应从实际部署、签名告警追到查询指标和日志。用 `slow-sql-diagnosis.json` 的支持证据 ID 回查 `slow-sql-timeline.json`，检查 GitHub 提交与部署一致。查看 `slow-sql.png` 的候选。
2. 对照 `security.json` 的调查和正式报告 ID。模型接收端返回 503，规则候选仍保留。飞书先拒绝再成功，同一消息 ID 保持不变，企业微信只接收一次。检查 `notifications.png` 的尝试次数和已发送状态。只验证测试服务回执，不证明真实群已读。
3. 观察服务延迟恢复、告警 `RESOLVED` 和重启后健康检查。另查 `partial` 中双部署调查的缺失证据与无正式报告的 404，以及缺映射调查的 `INCONCLUSIVE`。这两次调查的 ID 与主链路不同。

## 对照与质量门禁

配置仅供测试的 PostgreSQL 17，账户须能创建和删除独立 schema。把连接串通过本地环境变量 `RELYTHRA_TEST_DATABASE_URL` 注入，禁止指向共享库。运行下列第一条命令核对[发布归因对照](demo.md#发布归因对照评测)。后两条只需 Go、Git 和 Docker，读取已提交版本。

```bash
make control-eval
make evaluation
make evaluation-gate
```

- 对照先预检两轮，再各跑十轮。健康发布和共享依赖中断时的多部署应避免错误归因，宿主压力应进入前三且不产生错误高置信。检查 `relythra-controls-*/summary.json` 中的分子和分母。
- [固定集评测](../test/evaluation/README.md)用同一观测分别运行 v0 原序规则和 v1 证明过滤与本地排序。七例各十轮，加四十轮缺证据对照，共 110 对。重复轮次验证稳定性，不能外推到真实模型或其他服务。
- 每条评测命令都会打印自己的目录。先核对 `report.json` 中的 CreditPolicy（当前为 `final-output-v1`），查看 State、Gate、Expected 和 Recorded，再由 `report.md` 的未命中行号查 `pairs.jsonl` 和 `trials.csv`。报告生成成功不等于通过。发布要求 complete、110/110、pass 和门禁命令成功退出。

## 交付证据

[产品提案 #1](https://github.com/sunerien/relythra/issues/1) · [M4](https://github.com/sunerien/relythra/milestone/4) · [交付任务 #27](https://github.com/sunerien/relythra/issues/27) · [架构与 ADR](architecture.md) · [安全验收 #226](https://github.com/sunerien/relythra/pull/226)

以下是主干 [36890f4](https://github.com/sunerien/relythra/commit/36890f4ba7ede92118aae7f71ad6387cacf1fa32) 的本地复验记录。该提交没有通过发布质量门禁。保留这份基线用于核对 [#227](https://github.com/sunerien/relythra/issues/227) 的修复效果。

| 指标 | v0 | v1 | v1 要求 |
| --- | --- | --- | --- |
| Top-1 | 30/40 | 30/40 | ≥80% |
| Top-3 | 30/40 | 30/40 | ≥90% |
| 错误高置信率 | 0/30 | 0/30 | ≤10% |
| 缺证据正确弃答率 | 40/40 | 40/40 | ≥90% |

空卷调查 `e6ffcbdf-85a8-47e0-8b61-53d248577549` 关联报告 `93f1f41d-6088-4556-8fb3-e27a6b5a77a9`，保留 23 条证据。模型降级后调查状态为 `INSUFFICIENT_EVIDENCE`，服务恢复后告警状态为 `RESOLVED`。这些 ID 来自本地一次性验收，卷已清理，复跑应使用新回执中的 ID。

三种业务故障各一轮，九个阶段均通过。发布对照正确弃答 20/20、错误高置信 0/30、宿主压力前三命中 10/10。固定集证据完整率为 280/280，仍有十轮故障未命中。

| 查什么 | 从哪里复核 |
| --- | --- |
| 远端运行 | [基线 CI](https://github.com/sunerien/relythra/actions/runs/52100829169) 与[全部运行](https://github.com/sunerien/relythra/actions/workflows/ci.yml)。先核对 SHA 和运行尝试次数，再检查每项结果 |
| 业务与评测 | Backend 的 `inventory-evaluation-*`、`release-controls-*`、`paired-evaluation-*`。CI 运行报告模式，不能代替发布门禁 |
| 调查与投递 | `demo-smoke-artifacts-clean-slow-sql-*` 含报告、回执和截图。其余空卷和持久卷见[并行产物复核](demo.md#核验并行验收产物)。工件只保留三天，过期后按该提交复跑 |
| 镜像与发布 | 每轮 `images.txt` 和评测报告记录本地镜像身份。发布时按 [Tags](https://github.com/sunerien/relythra/tags) 与 [Releases](https://github.com/sunerien/relythra/releases) 核对提交、目标平台镜像摘要、SBOM 和来源证明。文档改动不产生镜像，本地 ID 不能当作注册表摘要或签名 |

## 按阶段定位

- **启动失败**。先看脚本打印的失败服务和端口。若手动演示状态异常，用 `./scripts/demo.sh status` 定位，检查密钥路径、权限和卷对应的旧密码。不要用删除卷解决口令不一致。
- **采样不全**。查失败目录的 `README.txt`、服务状态和 Prometheus 目标。桌面引擎的指标来自 Linux VM。若不支持绑定 Linux 的 `/proc` 或 `/sys`，改用上述空卷安全验收的容器内核视图。原始 cgroup 不证明容器身份。
- **报告或截图缺失**。先查调查是否终态、时间线是否完整，再看 Chrome 是否可用。保留本轮私有目录，切勿把原始日志、密钥或评测答案贴到公开评论。
- **发布被阻塞**。评测负责人按[当前计分口径](../test/evaluation/README.md#最终输出与证据分析)复核各案例的最终候选和缺失机制。历史通过记录不能替代同口径复验。部署负责人核对外部账号、群权限和内网边界，维护者复扫目标镜像，见[剩余风险](security/acceptance.md#剩余风险与复查)。Kubernetes 和公网多租户鉴权不在 v1 交付范围。
