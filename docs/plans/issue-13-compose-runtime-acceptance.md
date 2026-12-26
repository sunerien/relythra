# Issue 13 的实例边界与 Compose 验收

## 范围与回滚

按 ADR 0005 保持固定只读模板和显式映射。只在临时隔离的测试项目内操作测试副本。若需回滚，整体还原本提交，无数据迁移。旧 Evidence 不重写。

## 实施与验证

1. 在 `internal/connector/runtime/collector_test.go` 复现启动时间样本稀疏时，上一实例的观测被赋予下一实例身份的问题。修改 `collector.go`，保留不透明容器 ID 和观测，跨启动边界时不生成单一实例 ID。验证临界时间、时钟、缺失、替换、拒绝写操作和 Kubernetes 查询。
2. 在 `test/fixtures/runtime` 运行两个断网、只读、限额的副本。由 `scripts/runtime-smoke.sh` 控制两次有界增长、一次重启和一次替换。核对健康探测、工作集、主机可用内存、退出时间及新旧身份。控制操作不进入生产连接器。
3. 经 `internal/api/runtime_compose_test.go` 中的受控测试适配器把现场观测送入 Runtime 固定查询链，持久化后调用时间线 API 验证窗口与实例隔离。用已有 PostgreSQL 集成测试核对历史读取和完整时窗的健康对照，普通测试不依赖 Docker。
4. 在 Makefile 和 CI 接入独立验收。更新演示文档，执行 `make runtime-smoke`、`make check`、数据库集成测试、actionlint 与差异检查。
