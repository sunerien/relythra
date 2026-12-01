# Issue #13 Runtime 容器替换时间线 API 验证计划

**目标**：验证同一服务在容器替换前后的 Runtime Evidence 经 PostgreSQL 持久化后，公开 Investigation 时间线 API 仍可按各自不透明容器 ID 独立读取原历史窗口。

**架构**：集成测试通过生产 Runtime Connector 使用两个不同的显式 cgroup 映射生成两批采集结果，分别持久化到 `openDiagnosisTestDB` 创建的隔离 schema。随后通过 `GET /api/v1/investigations/{id}/timeline?source_type=RUNTIME&container_id=...` 分别读取旧、新容器记录，核对每个结果的 Evidence 数量、实例身份和观测窗口。

**技术栈**：Go、现有 Runtime Connector、PostgreSQL、`net/http/httptest`。

**需求依据**：Issue #13 的容器替换验收项及设计规格：旧实体和时间线在替换后仍可按原 `container_id` 和时间访问；`docs/plans/issue-13-runtime-memory-peer-api.md` 已有 Runtime 证据 API 集成测试的惯例。

## 全局约束

- 测试仅使用专用 schema，不得写入共享或生产数据库。
- 不增加外部查询、生产代码、数据库迁移、依赖或 Docker Socket 权限。
- 不透明容器 ID 不得包含原始 cgroup 标识；测试只比较 ID 与对应时间窗口。
- Issue #13 尚有其它验收项未完成，本切片使用 `Refs #13`。

---

### Task 1：验证 Runtime 容器替换经公开时间线 API 可独立查询

**文件**
- 新增：`docs/plans/issue-13-runtime-replacement-api.md`
- 修改：`internal/api/runtime_timeline_integration_test.go`

**接口**
- 输入：两个不同的显式映射 cgroup 身份、对应 Runtime 请求窗口和映射版本。
- 产出：旧、新不透明容器 ID 及 `container_id` 过滤后的 `store.InvestigationTimeline` 响应。

**步骤**
1. 在 API 集成测试中通过现有 `openDiagnosisTestDB`、`insertDiagnosisFixture`、`runtimeconnector.NewCollector` 和 `PersistRuntimeEvidence` 建立替换前后的两批 Evidence。
2. 对两个容器 ID 分别请求公开时间线 API，断言各返回四条容器模板 Evidence，且 `ObservedStart`/`ObservedEnd` 只属于对应采集窗口。
3. 检查返回的 Runtime `ValueSummary` 只包含对应不透明容器 ID 和 InstanceID，并确保旧窗口在新容器采集完成后仍可回读。
4. 执行定向 PostgreSQL 测试、Backend 全量检查、`git diff --check` 与 gitleaks。
5. 提交为 `test(api): verify runtime replacement timeline`；若测试暴露现有身份/过滤缺陷，则按失败证据修复生产实现并补回归测试。

**验收标准**
- 两批采集生成不同且不含原始 cgroup 字符串的容器 ID。
- 旧/新 ID 过滤分别返回恰好四条容器模板 Evidence，两个集合互不包含对方的观测时间窗或 InstanceID。
- PostgreSQL 集成测试在 PR Backend CI 实际运行且通过。

**风险与回滚**：预期风险为 `low`，初始范围仅增加隔离数据库集成测试和计划文档；可通过 Revert 提交回滚，无数据或部署步骤。
