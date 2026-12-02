# Issue #13 Runtime 内存增长 Smoke 计划

**目标**：让隔离 Compose smoke 显式触发有界 Inventory 内存增长故障，并证明受控 Prometheus 暴露了同一原始 cgroup 的增长样本。

**非目标**：本切片不把 raw cgroup 映射为服务/容器身份，不建立健康 peer 判定，不验证重启/OOM/容器替换，也不改变生产查询或 Agent 行为。

## 实施范围

- `scripts/demo-smoke.sh`：为本次专用 Compose 项目显式打开注入开关；在注入前保存 Prometheus 固定查询的 raw cgroup 内存样本，向 Inventory 内部 loopback 端点发送 8 次 POST，确认第 9 次被上限拒绝，再等待同一 cgroup 样本至少增长 16 MiB。
- `scripts/demo-assert.py`：新增固定 Prometheus 查询与前后样本快照校验，不输出 cgroup 标识或任意远端响应正文。
- `scripts/demo_assertions.py`、`scripts/demo_runtime_test.py`：添加纯函数，比较同一 cgroup ID 前后的有限、非负样本；测试增长阈值、低于阈值及样本身份不匹配。
- `Makefile`：将新的 Runtime smoke 断言测试纳入演示脚本测试发现。
- `docs/demo.md`：说明完整 smoke 会显式执行有界内存增长并检查 raw cgroup 指标，不能据此推断服务身份。

## 验收与验证

- 默认 `.env.example` 仍关闭该故障入口；只有 `demo-smoke.sh` 的隔离项目启用。
- HTTP 注入只在 Compose 内执行；8 次成功，第 9 次返回非成功状态。
- Prometheus 查询固定为 `container_memory_working_set_bytes`，只读且通过已有回环网关和临时只读 Token；过滤根 cgroup 且不接受用户或远端传入的 PromQL。
- 至少一个相同 `id` 样本较基线增加 16 MiB，等待上限 90 秒；否则 smoke 失败。
- 执行 Python 单元测试、脚本语法、Go 全量检查、Compose 配置渲染、`git diff --check` 和 gitleaks；Docker 可用时执行完整 `make demo-smoke`。

## 风险与回滚

风险为 `standard`：测试环境最多额外保留 32 MiB，超出注入上限不接受；Compose smoke 退出时清理独立项目和卷。回滚本 PR 即可移除该演练与断言，不影响运行时产品逻辑。
