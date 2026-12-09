# Issue #17 确定性证明与置信内核计划

**目标**：为四类已支持的故障方向提供版本化证明义务目录和纯函数置信评估器，按最小证明门槛、证据独立性、完整度、时间/范围一致性与反证，稳定地产生 `HIGH`、`MEDIUM`、`LOW` 或 `INCONCLUSIVE`。

**架构**：新增 `internal/diagnosis/proof.go`，实现确定性领域类型、四类故障的最小/高置信证明目录、输入验证、证据引用与独立来源计数及等级解释；在现有 `Analyze` 规则生成候选后，附加已由规则实际观察到的最低证明，并将未实现的高置信证明显式标为缺失。不执行外部调用，也不让 LLM 参与评级。

**需求依据**：Issue #17、产品提案 #1 第 7.5 节。当前 PR 是前置切片，使用 `Refs #17`。

**范围边界**：诊断候选 API 只增加可选 `proof` 对象，不改动前端展示；不新增数据库字段、迁移、依赖、查询模板或外部副作用。当前慢 SQL 规则只验证服务延迟样本与同服务、重叠时间窗内慢查询日志的关联，不比较基线，故最低义务命名为 `service_latency_observed`，不能声称已经证明延迟上升；同容器内存增长、配置错误日志和宿主机资源压力按现有规则实际验证结果标为最低义务满足。慢 SQL 的证明证据必须保留由规则确认的时间相关证据对；只有存在完整的相关证据对时才优先使用完整证据，否则保留部分证据对并维持低置信度。部署关联、反证调查、健康对照等未由现有规则验证的高置信义务保持缺失，不能因此产生高置信。不能把缺失证据视为健康或反证；“已检查且未发现”必须由明确的 `SATISFIED` 证明项表达。

## 全局约束

- 证据 ID 必须存在于同一次 Investigation，且只能引用可用的 `COMPLETE` 或 `PARTIAL` Evidence。
- 同一来源家族的多个模板/派生值只能计作一类独立证据；缺失组名、重复 ID、未知义务、非法状态和跨调查引用拒绝评估。
- 最低证明义务未全部满足时结果为 `INCONCLUSIVE`；高置信必须全部义务满足、至少两类独立来源、Evidence 完整、时间与范围一致且无反证。
- 对相同输入保持输出及数组排序稳定；规则目录和输出携带独立版本。
- 不声称置信等级是校准概率，也不把当前规则信号升级为根因结论。

---

### Task 1：先建立置信评估契约的失败测试

**文件**
- 新增：`internal/diagnosis/proof_test.go`
- 实现：`internal/diagnosis/proof.go`
- 集成：`internal/diagnosis/rules.go`
- 回归测试：`internal/diagnosis/rules_test.go`
- 文档：本计划

**接口**
- `EvaluateProofs(ProofEvaluationInput) (ProofEvaluation, error)` 消费 Investigation ID、故障类型、逐义务状态及被引用 Evidence 的 ID、来源类型、独立性组、完整度和 Investigation 归属。
- `Analyze` 把评估结果挂到 `Candidate.Proof`，复用确定性置信等级，并输出逐项状态、支持/反证 Evidence ID、去重后的独立来源数量与稳定解释。

- [x] **步骤 1：写失败测试**：覆盖四类目录存在且版本稳定；四类策略均可走到高置信门槛；高等级门槛、同 Prometheus 多模板去重、反证、部分/过期证据、时间/范围冲突、跨 Investigation/未知 Evidence/未知义务和来源不匹配拒绝、稳定排序和确定性输出。既有慢 SQL、内存、配置和宿主机规则验证 `Candidate.Proof` 最低义务映射。
- [x] **步骤 2：确认 RED**：先设 `GOCACHE=/tmp/relythra-go-cache` 重跑，测试因新增 API 尚不存在而在编译期失败；候选集成测试也因缺少 `Candidate.Proof` 字段而失败。首轮未设置临时缓存时由沙箱拒绝访问宿主 Go 缓存，未把环境错误误记为 RED。
- [x] **步骤 3：最小实现**：添加固定版本目录、来源类型/义务匹配和纯评估逻辑；把现有规则确实验证过的最低义务映射到候选，其余更强义务明确为缺失。缺失可选高置信义务给出 `MEDIUM`（至少两类独立完整证据），单来源或部分支持为 `LOW`；显著反证、最小义务缺失或候选冲突为 `INCONCLUSIVE`；缺失或过期 Evidence 不可引用为支持。
- [x] **步骤 4：确认 GREEN**：`GOCACHE=/tmp/relythra-go-cache go test ./internal/diagnosis -run 'Test(EvaluateProofs|ProofPolicy)' -count=1`、完整 diagnosis 包普通测试与 `-race` 均通过。`go vet ./internal/diagnosis` 先发现并修正了对测试辅助函数的误引用，之后通过。集成时修正为优先使用完整 Evidence，避免额外的部分采集副本降低已满足证据的等级。
**提交**：五个文件作为一个可构建切片提交，标题为 `feat(diagnosis): add versioned proof confidence engine`。

## 验证与后续接入

- 本 PR 增加现有候选的 `proof` 诊断详情并由纯内核计算置信等级；候选根因/症状/触发变更字段、部署变更相关性、反证调查、健康对照和高置信完整证据接入仍保留为 Issue #17 后续切片。
- 后续切片：为慢 SQL 增加 `database_query_latency_increased` 高置信义务。该义务只在同一服务、同一 Evidence 重叠窗口内，存在一条与慢查询日志时间相交、由至少三个时间严格递增且数值严格上升样本组成的查询延迟序列时满足；不定义数值阈值，也不表示延迟变化由发布导致。该义务缺失时，既有慢 SQL 候选仍可保留，但不能据此获得 `HIGH`。
- `GOCACHE=/tmp/relythra-go-cache make vet test build`：通过（在本机回环测试权限下重跑）。新增 Go 文件的 `gofmt` 检查和 `git diff --check` 通过。本机 Go 1.27.4 的 `make fmt-check` 报告 `internal/evidence/loki_test.go` 与 `internal/store/loki_evidence_integration_test.go`；这两个文件与 `origin/main` 相同，而 CI 固定 Go 1.26.x，因此本地格式检查结果不能代表远程门禁，最终以 CI 结果为准。
- 无迁移、配置或运行时部署影响；回滚为 revert 本 PR。完整 Issue 验收仍需领域评审和规则集成，故不得使用 `Closes #17`。

## 慢 SQL 延迟上升义务执行记录

- RED：新增 `TestAnalyzeSlowQueryProofOnlySatisfiesLatencyIncreaseForRisingSamples` 后，测试先因证明目录没有 `database_query_latency_increased` 义务而失败；扩充用例后又确认当前实现会把慢查询之前/之后发生的上升错误当作相关证明。
- GREEN：只把跨越至少一个同窗慢查询日志时间点的严格上升三点序列作为该义务证据；平坦、单点、事件前已结束或事件后才开始的上升序列保持 `missing`。证明策略版本升至 `v1.2.0`。
- `GOCACHE=/tmp/relythra-go-cache go test ./internal/diagnosis -count=1` 与 `GOCACHE=/tmp/relythra-go-cache go test -race ./internal/diagnosis -count=1` 均通过。
- 未比较部署前后基线，未使用业务 P95 模板，未判断查询路径 Diff，也未检查资源/流量反证；这些能力仍不能表述为已实现，且本次不提高候选到高置信。
