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

在要核验的提交上执行。固定集需要 Go、Git 和 Linux 容器模式的 Docker，无需外部模型或数据库。两个命令分别从 `git archive HEAD` 构建并打印自己的产物目录，未提交的改动不会进入评测。

```bash
git rev-parse HEAD
make evaluation
make evaluation-gate
```

- `make evaluation` 负责生成报告。即使质量未达标，也能成功退出。Backend CI 使用这个入口。
- `make evaluation-gate` 重新跑完整套评测，只有 v1 四项指标全部达标才能通过。核对退出码为零、`report.json` 中 `GitSHA` 等于当前提交、`State=complete`、`Expected=Recorded=110`、`Gate=pass`。用 `report.md` 的未命中行号回查 `pairs.jsonl` 和 `trials.csv`。新旧计分口径分开保存。
- [发布归因对照](demo.md#发布归因对照评测)另跑 `make control-eval`。用 `RELYTHRA_TEST_DATABASE_URL` 指向仅供测试的 PostgreSQL 17，账户须能创建和删除独立 schema。两轮预检后，每种场景正式跑十轮。核对 `relythra-controls-*/summary.json`，不要把这些轮次计入固定集。

## 交付证据

2026-12-29 复跑主干 [b00a682](https://github.com/sunerien/relythra/commit/b00a682d1301a154bbb2160d3c7e24eff1e82c80)，**v1 通过固定集门禁**。2026-12-30 完成[飞书和企业微信专用测试群投递](security/acceptance.md#专用测试群投递)，两个群各收到一条消息，两个链接均打开同一调查。[真实模型配对实测](#百炼模型配对实测)已完成。候选镜像及部署环境仍[待验收](security/acceptance.md#剩余风险与复查)。本次没有发布版本。

[固定集](../test/evaluation/README.md#评分口径)包含七个合成案例，每例十轮，另加四十轮缺证据对照，共 110 对。Top-1 和 Top-3 只计算四种故障的四十轮。重复运行用来检查稳定性。本次 `report.json` 记录的规则集为 `v0.57.0`，证明策略为 `v1.17.0`，提示模板为 `ranking-v3`。

| 指标 | v0 原序规则 | v1 最终报告 | v1 要求 |
| --- | ---: | ---: | ---: |
| Top-1 | 10/40 | 40/40 | ≥80% |
| Top-3 | 10/40 | 40/40 | ≥90% |
| 对照中出现错误 HIGH | 0/30 | 0/30 | ≤10% |
| 缺证据时正确弃答 | 40/40 | 40/40 | ≥90% |

在下列七个提交中，只有 Top-1 和 Top-3 的得分发生变化。两条路径的错误高置信均为 0/30，缺证据正确弃答均为 40/40。另有三项观察值保持一致，分别为输入证据完整性 280/280、宿主机压力前三命中 10/10、健康与多发布场景正确弃答 20/20。证据完整性衡量七十轮原始样本中的证据要求，无法保证最终报告命中。

### 固定集复验记录

按[上面的两个命令](#对照与质量门禁)分别复跑每行提交。七个提交的报告和门禁都完成了 110/110 对。每个版本的 Top-1 与 Top-3 命中数相同，表中每格代表这两项各自的成绩。`fail` 表示完整比较后门禁命令返回非零。

| 主干提交 | 规则集与计分口径 | v0 | v1 | v1 门禁 | CI 运行 / 产物 ID | 结果 SHA-256 前缀 |
| --- | --- | ---: | ---: | --- | --- | --- |
| [36890f4](https://github.com/sunerien/relythra/commit/36890f4ba7ede92118aae7f71ad6387cacf1fa32) | v0.54.0 · 旧口径 | 30/40 | 30/40 | `fail` | [52100829169](https://github.com/sunerien/relythra/actions/runs/52100829169) / `17973010622` | `65b5d866ba06` |
| [c297c8d](https://github.com/sunerien/relythra/commit/c297c8d120e0e921e118d05152f3b4ac0f839687) | v0.54.0 · 旧口径 | 40/40 | 40/40 | `pass` | [52107806586](https://github.com/sunerien/relythra/actions/runs/52107806586) / `17975377556` | `a39b27c48a99` |
| [97dbe30](https://github.com/sunerien/relythra/commit/97dbe3069630acbc9214fa5df3abc756a6d567f5) | v0.55.0 · 旧口径 | 40/40 | 40/40 | `pass` | [52239037209](https://github.com/sunerien/relythra/actions/runs/52239037209) / `18027986157` | `8d0387ab6ac4` |
| [6ab1545](https://github.com/sunerien/relythra/commit/6ab154576aaff8a402b5f591a287db5c228255df) | v0.55.0 · `final-output-v1` | 10/40 | 10/40 | `fail` | [52258716803](https://github.com/sunerien/relythra/actions/runs/52258716803) / `18034447708` | `0a3bc2573645` |
| [b357940](https://github.com/sunerien/relythra/commit/b3579408d81bc062281376a08608f0b1b100d07e) | v0.56.0 · `final-output-v1` | 10/40 | 10/40 | `fail` | [52431153348](https://github.com/sunerien/relythra/actions/runs/52431153348) / `18105444929` | `e597e924510c` |
| [5ff5469](https://github.com/sunerien/relythra/commit/5ff5469579f48a76f2a24f9e0b4908a179d738ba) | v0.57.0 · `final-output-v1` | 10/40 | 40/40 | `pass` | [52436058525](https://github.com/sunerien/relythra/actions/runs/52436058525) / `18108489933` | `5dc548be1734` |
| [b00a682](https://github.com/sunerien/relythra/commit/b00a682d1301a154bbb2160d3c7e24eff1e82c80) | v0.57.0 · `final-output-v1` | 10/40 | 40/40 | `pass` | [52497797106](https://github.com/sunerien/relythra/actions/runs/52497797106) / `18135675740` | `5dc548be1734` |

打开表中的 CI 运行，下载 `paired-evaluation-<运行号>-1`。产物保留三天，过期后可在独立检出中按表中提交复跑。在含 `pairs.jsonl` 的目录执行[摘要命令](../test/evaluation/README.md#复核与恢复)。表末列是去掉两条路径计时字段后计算的 SHA-256 前 12 位（jq 1.8.2）。逐行核对后，每个提交的本地报告、门禁与 CI 三份配对结果除计时字段外均一致。

1. 在 `36890f4` 上，两条路径都漏掉了查询条件变更的十轮，命中 30/40（75%），见[历史问题 #227](https://github.com/sunerien/relythra/issues/227)。[修复 #229](https://github.com/sunerien/relythra/pull/229) 补充部署与查询关联，十轮故障和十轮对应缺证据对照的 `InputSHA256` 发生变化。旧评测器能根据证据补出具体机制，40/40 不能说明报告写出了该机制。
2. 对比 `97dbe30` 与 [#238](https://github.com/sunerien/relythra/issues/238) 合入后的 `6ab1545`，110 对输入和两条路径的 `Raw` 输出相同。[现行口径](../test/evaluation/README.md#最终输出与证据分析)标记为 `CreditPolicy=final-output-v1`。一个候选要得分，输出必须明确指出机制、匹配实体且具有有效支持引用。通用慢查询命中十轮，另三类未命中，两条路径降至 10/40（25%）。缺少该标记的旧结果仅作历史记录。
3. 对比 `b357940` 与 [#262](https://github.com/sunerien/relythra/issues/262) 合入后的 `5ff5469`，案例、输入、计分口径、候选顺序和置信等级保持一致。v1 在[额外证据满足要求](adr/0014-rule-reports.md#具体机制与证据边界262)时明确提出无效超时、查询计划可能退化或内存可能滞留。评测器将对应规则的明确表述映射到机制标签。三类各新增十次命中，v0 没有变化。`b00a682` 复现了这组结果。

### 排序与真实环境

固定集的 v1 使用本地参考排序器 `offline-support-v1`。v0 与 v1 在证明过滤和机制表述上也有差异，不能把命中数差距归因于排序。在 `b00a682` 上单独执行以下命令，查看 `TestHeldOutRanking` 的 `all distinct=20` 汇总行和[各组记录](../test/evaluation/README.md#独立排序对照)。

```bash
go test -count=1 -v ./test/evaluation -run '^TestHeldOut'
```

这组对照有 20 个不同窗口，每个重复三次，共 60 对，每个窗口只计一票。在有目标的 12 个窗口中，规则排序首位命中 6/12，辅助排序 5/12，前三均为 11/12。辅助排序使首位由错变对三次、由对变错四次。没有观察到首位净提升。真实服务的单轮结果见下表。

### 百炼模型配对实测

2026-12-30 在 [e274338](https://github.com/sunerien/relythra/commit/e274338097b91ca73046baede25951d365fae4f0) 完成 [#248](https://github.com/sunerien/relythra/issues/248) 的独立验收。**在 12 个有明确目标的窗口中，模型没有修正任何首位误判，也没有引入新的首位误判**。本轮结果不支持默认启用模型。

| 同一批 20 个窗口 | Top-1 | Top-3 | 错误 HIGH | 报告弃答 | 远端请求 |
| --- | ---: | ---: | ---: | ---: | ---: |
| 确定性规则 | 6/12 | 11/12 | 0/20 | 5/20 | 0 |
| 离线参考排序器 | 5/12 | 11/12 | 0/20 | 5/20 | 0 |
| 百炼北京 `deepseek-v4.1-flash-1214` 辅助排序 | 6/12 | 11/12 | 0/20 | 5/20 | 15 |

**分母与限制**。每个窗口只计一票。15 个窗口有合格候选，授权投影去重后只有 7 种。每个合格窗口请求一次，15 次均返回 HTTP 200，响应模型匹配且建议通过结构和证据引用校验。模型主动弃答、拒绝、超时和回退均为 0。另 5 个窗口没有合格候选，未发请求，计入报告弃答。样本含合成信号和重复投影，无法推断生产效果。

**耗时与费用**。同一份分析结果上，20 次规则报告构建的 P50/P95 为 5.5/39.2 微秒，20 次辅助评审（含 5 次跳过）为 0.973/1.876 秒。其中 15 次成功调用单独计时为 1.228/2.708 秒。分位数使用最近秩，调用耗时包含网络，均不含采集。两种离线路径均无外部推理费用。服务返回输入 14,565、输出 2,987 token，按[百炼北京忙时单价](https://help.aliyun.com/zh/model-studio/model-pricing)估算为 `(14565 × 2 + 2987 × 8) / 1000000 = 0.053026` 元人民币。未扣缓存折扣或免费额度，未核对账单。

**调用范围**。仅本轮隔离验收获准使用限额密钥，预算 1 美元，最多 15 次，不重试。每次沿用 `ranking-v3`、温度 0、严格 JSON Schema、最多 2,048 个输出 token 和 10 秒超时。临时 Go overlay 使用百炼的 `/compatible-mode/v1/chat/completions` 并设置 `enable_thinking=false`，增加请求大小检查和用量统计。没有改动生产 Worker、默认网关路径或 [ADR 0016](adr/0016-model-candidates.md) 的零计费要求。未验证生产环境直接连接百炼。

**反例与复验**。本地使用相同快照和评审路径，检查答案字段、原始服务名、主机、容器标识和日志标记不会进入请求，核对两条路径的输入证据和候选资格数一致。重复 JSON 键导致 15/15 次拒绝并保留规则顺序，合法空列表导致 15/15 次主动弃答，服务不可用导致 15/15 次回退。三组均另有 5 次跳过。以上故障和空列表均由本地模拟，未计入真实调用。服务端未返回用量的失败尝试不能按免费处理。

使用独立测试库复核离线对照和 Worker 行为，以下命令不访问真实模型。再次运行真实对照需要独立的服务商、数据留存和预算授权，禁止使用生产证据或将密钥交给 CI。

```bash
go test -count=1 -v ./test/evaluation -run '^TestHeldOut'
: "${RELYTHRA_TEST_DATABASE_URL:?请指定独立测试库}"
go test -race -count=1 ./internal/model ./internal/diagnosissnapshot ./internal/worker
```

### 历史交付与产物

[产品提案 #1](https://github.com/sunerien/relythra/issues/1) · [M4](https://github.com/sunerien/relythra/milestone/4) · [交付任务 #27](https://github.com/sunerien/relythra/issues/27) · [架构与 ADR](architecture.md) · [安全验收 #226](https://github.com/sunerien/relythra/pull/226)

`36890f4` 的[本地空卷验收记录](https://github.com/sunerien/relythra/blob/abf6f3393b6a6bd6db9a82b725e7e6a709a43c44/docs/verification.md#L94)中，调查 `e6ffcbdf-85a8-47e0-8b61-53d248577549` 关联报告 `93f1f41d-6088-4556-8fb3-e27a6b5a77a9`，保留 23 条证据。模型降级后调查状态为 `INSUFFICIENT_EVIDENCE`，服务恢复后告警状态为 `RESOLVED`。本地卷已清理。CI 和[复跑](#正式报告与通知)会产生自己的 ID。

在[历史基线](https://github.com/sunerien/relythra/actions/runs/52100829169)和[本次主干](https://github.com/sunerien/relythra/actions/runs/52497797106)中，按下表查找同一提交的产物。核对运行尝试次数和实际检出的提交。PR 的测试合并提交可能与分支头不同。

| 命令 | 产物与结论边界 |
| --- | --- |
| `make fault-smoke` | `inventory-evaluation-*` 的三种故障各一轮，基线、故障、恢复共九个阶段均通过。仅验证业务行为 |
| `make control-eval` | `release-controls-*` 中的 `summary.json` 记录正确弃答 20/20、错误高置信 0/30、宿主机压力前三命中 10/10 |
| `make security-acceptance` | 对照 `demo-smoke-artifacts-clean-slow-sql-*` 的 `report.json`、`security.json` 与截图。测试接收端的回执仅适用于本地演练。[专用测试群实收记录](security/acceptance.md#专用测试群投递)单独核对 |
| [并行产物复核](demo.md#核验并行验收产物) | 当前矩阵的任务数与早期版本不同。复核旧运行时使用相应提交的脚本和任务清单 |

[候选镜像验收 #250](https://github.com/sunerien/relythra/issues/250) 还需要目标架构镜像摘要、SBOM、来源证明、扫描和回滚记录。`images.txt` 和评测报告仅给出本地镜像身份。核对 [Tags](https://github.com/sunerien/relythra/tags) 与 [Releases](https://github.com/sunerien/relythra/releases) 时，应使用获批的候选提交和发布物。

## 按阶段定位

- **启动失败**。先看脚本打印的失败服务和端口。若手动演示状态异常，用 `./scripts/demo.sh status` 定位，检查密钥路径、权限和卷对应的旧密码。不要用删除卷解决口令不一致。
- **采样不全**。查失败目录的 `README.txt`、服务状态和 Prometheus 目标。桌面引擎的指标来自 Linux VM。若不支持绑定 Linux 的 `/proc` 或 `/sys`，改用上述空卷安全验收的容器内核视图。原始 cgroup 不证明容器身份。
- **报告或截图缺失**。先查调查是否终态、时间线是否完整，再看 Chrome 是否可用。保留本轮私有目录，切勿把原始日志、密钥或评测答案贴到公开评论。
- **发布被阻塞**。评测负责人按[当前计分口径](../test/evaluation/README.md#最终输出与证据分析)复核各案例的最终候选和缺失机制。历史通过记录不能替代同口径复验。部署负责人核对外部账号、群权限和内网边界，维护者复扫目标镜像，见[剩余风险](security/acceptance.md#剩余风险与复查)。Kubernetes 和公网多租户鉴权不在 v1 交付范围。
