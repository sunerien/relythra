# Issue #16 演示验收报告实现计划

## 范围与验收

为每次成功的演示 smoke 保存可复查的报告，三轮报告分别标记独立空卷、持久项目首次运行、已有卷复跑。报告包含源 Commit、UTC 开始时间与数据采集结束时间、Compose 项目、实际镜像 ID，以及内存增长/目标不可用调查和慢 SQL 调查的 API 上下文、时间线与固定规则诊断快照。已有卷报告附上复跑前核验的历史调查 ID。文件有界、脱敏，并由 CI 上传。

本轮沿用 Issue #16、M2、`type:test`、`standard`、`area:qa`。截图、Agent 状态机和父任务整体验收继续由 Issue #16 追踪。

## 实现步骤

1. 新增 `scripts/demo_report_test.py`，通过受控 HTTP 返回体和 Compose 输出验证报告内容、三种卷模式、调查归属、API 失败、截断或非法 JSON、脱敏和文件权限。先执行 `make demo-artifact-check`，确认报告模块缺失导致新测试失败。
2. 新增 `scripts/demo_report.py`，复用 `demo_artifacts.py` 的限时/有界 HTTP 与 Compose 采集、Secret 读取和脱敏写入。只访问本次隔离 API 的固定只读路径。报告生成失败返回非零，禁止打印成功。
3. 在 `scripts/demo-smoke.sh` 保留首次调查 ID、UTC 开始时间和复跑前核验 ID，全部现有断言通过后生成唯一目录的报告。默认根目录沿用 `RELYTHRA_DEMO_ARTIFACT_DIR`。新增脚本接线检查，确保报告先于成功输出。
4. `.github/workflows/ci.yml` 在演示步骤成功或失败后上传报告/诊断，三天保留期。`docs/demo.md` 描述各卷模式、版本与受控 GitHub fixture 边界、报告文件、失败语义和截图缺口。
5. 执行 Python 回归、shell 语法与本地启动检查、Go 1.26 格式/vet/test/build、前端检查、Compose 渲染、gitleaks 和 diff 检查。独立 code-review 后推送新 PR，关联 `Refs #16` 并核验最终 HEAD 的三项远程 CI。

## 取舍与回滚

既有 ADR 0002 将 Investigation 终态绑定到假设生成与验证阶段，ADR 0010 区分采集任务和 Agent。本轮补齐已明确的验收交付材料，保留 API 返回的真实状态。复用现有标准库采集器，无新增依赖、schema 或外部写能力。回滚本 PR 恢复成功路径仅输出终端结果的行为。

## 分支清理记录

PR #127 已 squash 合并到 `41cf0da`，远端来源分支自动删除。本地 `test/16-existing-volume-smoke` 因原提交与 squash 提交缺少祖先关系，`git branch -d` 拒绝删除。按仓库禁止 `-D` 的规则暂留，由当前维护者在后续清理任务中处理。
