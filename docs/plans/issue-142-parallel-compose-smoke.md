# Issue #142 并行 Compose 验收计划

## 目标与边界

从最新 `origin/main` 创建独立分支，保留 clean、persistent-first、existing-volume 三轮完整验收。CI 使用两个独立 runner，持久卷两轮顺序执行。保留 `Backend`、`Frontend`、`Compose smoke` 三项必需门禁。应用、数据模型、观测窗口与故障断言沿用现有实现。

## 实现与验证

1. `scripts/demo_repeat_smoke_test.py` 使用受控 make/docker 验证默认三轮、持久卷两轮、共享项目和凭据、各轮失败中止、清理失败传播与非法参数提前拒绝。
2. `scripts/demo-repeat-smoke.sh` 增加 `--persistent-only`，默认执行三轮。创建资源前验证参数，初始化前清除继承的持久化期望。
3. `.github/workflows/ci.yml` 增加独立干净环境与持久卷 Job，分别上传唯一产物。`Compose smoke` 使用 `always()` 汇总四个依赖的显式 success 结果。
4. 使用 actionlint 验证工作流，解析配置后核对并行依赖、验收命令、产物命名与上传条件，对汇总命令遍历结果组合，只有全成功通过。
5. 执行 `make fmt-check vet test build case-check demo-artifact-check dev-script-check`、`make web-check`、脚本语法、diff 与 gitleaks。远程 CI 在最终 HEAD 单独记录，本轮遵循用户要求读取一次状态。
6. 同步 `docs/demo.md`、README 和 AGENTS 的入口及门禁说明，按 code-review 分别复查规范与需求符合度。创建普通 PR，人工 Review 由维护者完成。

## 风险与回滚

风险为 `high`，改动 CI 基础设施与合并门禁。并行会增加同时使用的 runner，冷启动与排队可能影响耗时。回滚本 PR 恢复顺序执行与原有产物名称。跨里程碑维护任务不设置里程碑。

已完成的 CI run 49695320648 用时 33 分 50 秒，三轮演示用时 32 分 31 秒。约 22–25 分钟为日志推算，实测优化结果待新 CI 完成。

## 执行记录

- 红灯验证确认旧脚本忽略非法参数，并在持久卷模式仍执行三轮，5 项测试中 3 个断言失败。
- 增加模式选择后，5 项测试通过，包含默认三轮、持久卷复用、逐轮失败和清理失败子场景。
- 完整脚本套件发现默认完成提示有既有断言，恢复默认三轮的原提示，持久卷模式使用两轮提示，保留现有调用方可观察输出。
- Go 1.26.5 下执行 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，演示脚本套件实际执行 97 项测试。未为普通 Go 测试配置集成数据库，数据库依赖用例的执行情况由独立集成与远程 Backend 验证。
- `make web-check` 通过，包含 ESLint、TypeScript、57 项 Vitest 与生产构建。Vite 保留现有大于 500 kB 的 chunk 提示。
- actionlint 1.7.7 验证通过。用系统 Ruby 解析实际 YAML，Python 标准库核对并行依赖、命令、产物名称、上传条件及四项 needs 到环境变量的映射。运行实际汇总 Bash 对 success/failure/cancelled/skipped/空值的 625 种组合，只有全 success 时返回 0。
- `git diff --check` 与 `gitleaks dir --no-banner --redact` 通过。确认完整单轮脚本、断言、Prometheus 与 Grafana 配置无 diff，240 秒历史、90 秒等待与完整故障断言继续由相同入口执行。
- 按 code-review 冻结 main 基线与当前 diff，分别复查规范与需求。Action SHA、最小权限、失败传播、独立 runner、持久卷顺序、临时资源清理与本地默认入口均符合本轮范围，人工评审及远程验收待维护者与最终 HEAD CI 完成。
