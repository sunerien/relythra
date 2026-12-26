# Issue #142 并行 Compose 验收计划

## 首轮目标与边界

从最新 `origin/main` 创建独立分支，保留 clean、persistent-first、existing-volume 三轮完整验收。CI 使用两个独立 runner，持久卷两轮顺序执行。保留 `Backend`、`Frontend`、`Compose smoke` 三项必需门禁。应用、数据模型、观测窗口与故障断言沿用现有实现。

## 首轮实现与验证

1. `scripts/demo_repeat_smoke_test.py` 使用受控 make/docker 验证默认三轮、持久卷两轮、共享项目和凭据、各轮失败中止、清理失败传播与非法参数提前拒绝。
2. `scripts/demo-repeat-smoke.sh` 增加 `--persistent-only`，默认执行三轮。创建资源前验证参数，初始化前清除继承的持久化期望。
3. `.github/workflows/ci.yml` 增加独立干净环境与持久卷 Job，分别上传唯一产物。`Compose smoke` 使用 `always()` 汇总四个依赖的显式 success 结果。
4. 使用 actionlint 验证工作流，解析配置后核对并行依赖、验收命令、产物命名与上传条件，对汇总命令遍历结果组合，只有全成功通过。
5. 执行 `make fmt-check vet test build case-check demo-artifact-check dev-script-check`、`make web-check`、脚本语法、diff 与 gitleaks。远程 CI 在最终 HEAD 单独记录，本轮遵循用户要求读取一次状态。
6. 同步 `docs/demo.md`、README 和 AGENTS 的入口及门禁说明，按 code-review 分别复查规范与需求符合度。创建普通 PR，人工 Review 由维护者完成。

## 风险与回滚

风险为 `high`，改动 CI 基础设施与合并门禁。并行会增加同时使用的 runner，冷启动与排队可能影响耗时。回滚本 PR 恢复顺序执行与原有产物名称。跨里程碑维护任务不设置里程碑。

已完成的 CI run 49695320648 用时 33 分 50 秒，三轮演示用时 32 分 31 秒。约 22–25 分钟为日志推算，实测优化结果待新 CI 完成。

## 首轮执行记录

- 红灯验证确认旧脚本忽略非法参数，并在持久卷模式仍执行三轮，5 项测试中 3 个断言失败。
- 增加模式选择后，5 项测试通过，包含默认三轮、持久卷复用、逐轮失败和清理失败子场景。
- 完整脚本套件发现默认完成提示有既有断言，恢复默认三轮的原提示，持久卷模式使用两轮提示，保留现有调用方可观察输出。
- Go 1.26.5 下执行 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，演示脚本套件实际执行 97 项测试。未为普通 Go 测试配置集成数据库，数据库依赖用例的执行情况由独立集成与远程 Backend 验证。
- `make web-check` 通过，包含 ESLint、TypeScript、57 项 Vitest 与生产构建。Vite 保留现有大于 500 kB 的 chunk 提示。
- actionlint 1.7.7 验证通过。用系统 Ruby 解析实际 YAML，Python 标准库核对并行依赖、命令、产物名称、上传条件及四项 needs 到环境变量的映射。运行实际汇总 Bash 对 success/failure/cancelled/skipped/空值的 625 种组合，只有全 success 时返回 0。
- `git diff --check` 与 `gitleaks dir --no-banner --redact` 通过。确认完整单轮脚本、断言、Prometheus 与 Grafana 配置无 diff，240 秒历史、90 秒等待与完整故障断言继续由相同入口执行。
- 按 code-review 冻结 main 基线与当前 diff，分别复查规范与需求。Action SHA、最小权限、失败传播、独立 runner、持久卷顺序、临时资源清理与本地默认入口均符合本轮范围，人工评审及远程验收待维护者与最终 HEAD CI 完成。

## 追加裁决与场景并行计划

用户于 2026-12-16 要求继续增加并行度。run 49709642488 的 clean Job 为 12 分 32 秒，持久卷 Job 为 23 分 35 秒，后者成为关键路径。

- 将完整演示的 Runtime 故障和慢 SQL 故障按场景拆分，CI 使用四个独立 runner，分别执行两种场景的 clean 和 persistent 验收。每个 persistent runner 内仍先初始化再复跑，保留各自项目、卷、凭据和同场景历史调查验证。基础冒烟独立运行。
- `scripts/demo-smoke.sh` 增加严格的 `RELYTHRA_DEMO_SMOKE_SCENARIO=all|runtime|slow-sql`。默认 all 继续执行原有完整链路，两个场景各自执行原断言和公共权限、隔离、恢复与重启断言。Runtime 场景保留 240 秒历史与 90 秒等待。持久化检查按场景要求三种或五种来源，均要求至少八条 Runtime 证据和已恢复告警。
- `scripts/demo_report.py` 增加显式场景元数据与对应 ID 校验，每份报告只声明实际运行的场景。默认 all 仍严格要求两个不同 ID。历史 ID 必须与本轮不同。
- `scripts/demo_repeat_smoke_test.py` 与新增脚本测试先验证场景透传、场景选择、非法模式在资源创建前拒绝、报告参数及失败传播。`scripts/demo_report_test.py` 增加单场景报告及错误 ID 拒绝。先记录红灯，再实现。
- `.github/workflows/ci.yml` 使用固定矩阵 runtime/slow-sql 和严格矩阵失败聚合。保留 Backend、Frontend、Compose smoke 名称，汇总还要求基础冒烟成功。矩阵 `fail-fast: false`，每个场景独立产物名并保留失败诊断。更新 README、AGENTS、demo 文档、Issue 和 PR。
- 验证使用完整 Python 演示套件、Go 检查、前端检查、actionlint、实际 YAML 的矩阵与聚合脚本结果组合、gitleaks 和 diff 检查。真实 Compose 以当前 HEAD 的远程 CI 为证，本地现有 Alpine 索引 TLS 故障单独记录。
- 风险 high，场景隔离改变验收拓扑。默认完整入口用于继续检查两个故障顺序执行的兼容性。回滚追加提交可恢复双链完整演示，回滚整个 PR 可恢复原串行验收。新的加速幅度待实际运行。

## 场景并行执行记录

- 实施期间回读发现 PR #143 已合并，`origin/main` 为 `ff8dd63`。确认旧 HEAD 与最新 main 文件树相同后，从最新 main 创建 `sunerien/ci/142-compose-scenario-matrix`，保留本轮未提交改动并单独创建普通 PR。
- 场景路由与报告新增测试在实现前失败，复跑脚本新增非法场景测试也先出现预期失败。实现后完整 Python 演示套件 105 项测试通过，覆盖默认 all、单场景选择、两轮场景透传、非法模式、失败退出码、清理与报告 ID 边界。
- Go 1.26.5 执行 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过。普通套件未设置集成数据库。另在 Kiri 复用已有 PostgreSQL 17 镜像启动独立临时容器，执行 `go test ./internal/store -run '^TestDemoSmokePersistedCollection$' -count=1 -v`，真实迁移和三种场景共 42 个查询子用例通过，包含缺来源、未恢复告警、未完成任务和 Runtime 数量不足等边界。
- `make web-check` 通过，57 项 Vitest 及生产构建通过，保留已有大于 500 kB 的 chunk 提示。actionlint、gitleaks 和 diff 检查通过。
- 解析实际 YAML，确认两套固定场景矩阵、独立基础冒烟、唯一产物名与三天保留期。执行汇总 Bash 遍历五项依赖各自 success/failure/cancelled/skipped/空值的 3125 种组合，仅全部 success 通过。
- 按 code-review 复查场景路由前后调用、报告范围、持久卷历史查询、矩阵失败传播与默认 all 兼容性。慢 SQL 保留已有延迟样本预热和真实两分钟告警求值，Runtime 保留历史窗口和增长等待。完整 Compose E2E、本次加速幅度和人工评审待新 PR 最终 HEAD 验证。本地此前基础冒烟被 Alpine 镜像内 APK 索引 TLS 错误阻断。

## 前后端与 Compose 同时启动

[CI 316](https://github.com/sunerien/relythra/actions/runs/50001648080) 的 Runtime 持久卷任务耗时约 17 分 45 秒。两轮都需建立真实的内存观测历史，第二轮还要读取第一轮的调查记录。保留两轮顺序和每轮公共检查，利用已有等待时间执行数据库演练。

1. 在 `.github/workflows/ci.yml` 去掉三个 Compose 任务对前后端的启动依赖。最终汇总保持五组依赖和逐项成功检查。用 actionlint 检查语法，解析实际工作流并执行汇总命令的 3125 种输入组合。
2. 在 `scripts/demo-smoke.sh` 将 Runtime 单场景的数据库检查放到采集历史期间。`scripts/demo_smoke_scenarios_test.py` 验证每轮都执行两次故障及恢复、恢复失败时停止注入并清理、其他场景顺序不变。
3. 在 `deploy/docker/go.Dockerfile` 延后声明二进制参数，复用公共依赖层和构建器本地的 Go 编译缓存，不改变镜像入口或发布流程。运行 `make check` 和真实 PostgreSQL 持久化查询测试。
4. 远程验收对比各任务实际启动和结束时间，检查四份场景产物与六份报告。并发增加会放大排队和失败时的资源消耗。回退本轮提交可恢复前后端成功后启动 Compose、原数据库检查顺序和原构建方式。

## 主干实测和报告校验

在 [主干运行 51947080544](https://github.com/sunerien/relythra/actions/runs/51947080544) 上核验已合并的矩阵。提交 `080e96c4f5c8057e8c0ecc654e65cda6e416e89d`，第 1 次尝试，UTC 12:22:27 至 12:39:04，共 16 分 37 秒。下表来自本次工作流的任务元数据。镜像阶段按日志中 BuildKit 首次读取构建定义至最后一次导出或解析镜像元数据的秒级时间差估算，不含服务启动、观测和清理。

| 任务 | 相对启动时间 | 用时 | 镜像阶段约用时 |
| --- | ---: | ---: | ---: |
| Backend | 8 秒 | 94 秒 | — |
| Frontend | 7 秒 | 101 秒 | — |
| 基础冒烟 | 8 秒 | 58 秒 | 40 秒 |
| Runtime 空卷 | 7 秒 | 486 秒 | 65 秒 |
| 慢 SQL 空卷 | 9 秒 | 397 秒 | 68 秒 |
| Runtime 持久卷 | 6 秒 | 980 秒 | 首轮 61 秒，复跑 1 秒 |
| 慢 SQL 持久卷 | 7 秒 | 632 秒 | 首轮 64 秒，复跑 1 秒 |
| Compose smoke | 993 秒 | 3 秒 | — |

七个前置任务在 6 至 9 秒内启动，偏移包含调度，无法单独测出排队时间。四个演示 runner 首次构建合计约 258 个 runner 秒，彼此重叠。两条持久卷链在各自 runner 上复用构建缓存。Runtime 持久卷最后完成，汇总约 7 秒后开始。保留每轮真实观测窗口和两轮串行约束。

对照 [原串行运行](https://github.com/sunerien/relythra/actions/runs/49695320648) 的 33 分 50 秒，这轮总耗时少了 17 分 13 秒。与 [双链运行](https://github.com/sunerien/relythra/actions/runs/49709642488) 的 23 分 35 秒持久卷任务相比，这轮最长的持久卷任务少了 7 分 15 秒。提交、缓存和 runner 条件不同，单次差值不代表稳定提速幅度。

按[核验步骤](../demo.md#核验并行验收产物)下载四份产物。两个场景各有 clean、persistent-first、existing-volume 三份报告。两次复跑均引用各自首轮调查，六个调查互不重复，全部已恢复，均有八条 Runtime 记录。Runtime 三份诊断为 `INCONCLUSIVE`，慢 SQL 三份为 `CANDIDATES_FOUND`。用基线规则执行六次离线复算，诊断字段全部一致。

本次将单任务校验放入原 runner 上传之前。整轮下载与耗时检查可独立执行，不为 CI 新增权限、任务或等待步骤。若校验规则与后续报告格式冲突，先核对场景和格式版本，回滚本轮提交可恢复既有矩阵和上传行为。上述记录仅证明主干样本，本次 PR 的最终 CI 与评审另行核对。
