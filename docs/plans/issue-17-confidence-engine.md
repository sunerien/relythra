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

## 接口与查询延迟同步上升切片

需求依据为产品提案 #1 第 7.5 节慢 SQL 证据矩阵和 Issue #17。本切片复用固定 `prometheus.service.latency.v1`、数据库延迟与慢查询日志 Evidence，在现有候选中增加高置信义务 `service_and_query_latency_rise_correlated`。两条指标均须存在至少三个时间严格递增、数值严格上升的连续样本，且同一条非越窗日志的时间点同时位于两段趋势之内。三份 Evidence 必须归属同一服务并使用三者观测窗的交集。完整的三方证据优先，只有部分证据时保留 PARTIAL 降级。

本轮沿用从最新 `origin/main` 创建的 `sunerien/feat/17-correlated-service-latency` 分支，接续工作区已有测试草稿，顺序执行。原始草稿保存在工作区外的临时补丁中。

### 实现与验证

1. 修改 `internal/diagnosis/rules_test.go`，补齐草稿的 Evidence 构造辅助函数，修正空日志用例，并验证正例、缺失/平坦/单点/错服务/错观测窗、两条趋势跨不同日志，以及 COMPLETE/PARTIAL 优先规则。通过正常 `Analyze` 入口断言证明状态、三个引用、独立来源数和置信等级。先运行 `GOCACHE=/tmp/relythra-go-cache go test ./internal/diagnosis -run 'TestAnalyzeSlowQuery(RequiresCorrelated|ThreeWay)' -count=1`，确认缺少该证明义务导致失败。
2. 修改 `internal/diagnosis/rules.go`，注册已有业务延迟模板、沿用来源/实体/版本/完整度校验，收集业务延迟 Evidence。在 `attachCandidateProof` 中依据已有 latency-log 证据对及同服务业务延迟，复用 `hasIncreasingLatencyTrendNearSlowQuery`，逐条日志检查共同趋势并优先选完整三方引用。新证明引用同步进入候选支持证据并保持稳定排序。
3. 修改 `internal/diagnosis/proof.go` 和 `internal/diagnosis/proof_test.go`，注册新高置信义务及允许的 Prometheus/Loki 来源，将策略版本升至 `v1.3.0`，更新完整证明测试。缺失该义务仍保留已有最低证明候选。
4. 执行 diagnosis 普通测试和 race 测试、全量 Go vet/test/build、前端检查、评测夹具和演示脚本检查、改动文件 gofmt、diff 检查和 gitleaks。适用数据库集成与 Compose smoke 由可用隔离环境或 PR CI 验证，分别记录实际结果。
5. 按 `origin/main...HEAD` 复查规范和需求符合度，提交一个可独立回滚的功能 Commit 并创建中文说明的 Draft PR。沿用 M3 与 `type:feature`、`high`、`area:backend`、`area:agent`。本切片继续 `Refs #17`。

兼容性为新增证明项和策略版本，JSON 结构、数据库、查询模板、依赖与外部副作用均无变更。回滚点为 revert 本切片 Commit。部署前后基线、Diff 关联和资源/流量反证仍待后续交付。

### 本轮执行结果

- RED 阶段补齐既有草稿辅助函数后，新关联测试因目录缺少 `service_and_query_latency_rise_correlated` 而失败。实现后 diagnosis 全包测试与 `-race` 均通过。
- `GOCACHE=/tmp/relythra-go-cache make vet test build case-check demo-artifact-check` 通过，包含一条评测用例与 93 条演示产物测试。
- `npm --prefix web ci` 与 `make web-check` 通过，包含 ESLint、TypeScript、57 条 Vitest 测试和生产构建。安装输出报告既有依赖有一项 high 和一项 critical 漏洞，构建报告大于 500 KiB 的 chunk 警告。
- 在 Kiri 创建绑定 `127.0.0.1:56593` 的独立临时 PostgreSQL 17 容器，设置 `RELYTHRA_TEST_DATABASE_URL` 后运行 `GOCACHE=/tmp/relythra-go-cache go test ./internal/store ./internal/api ./migrations -count=1` 通过。容器使用 `--rm`，测试后已停止并清理。
- 改动 Go 文件的 gofmt、`git diff --check` 和 `gitleaks dir --no-banner --redact` 通过。`make fmt-check` 在本机 Go 1.27.4 下仍报告两个与 `origin/main` 一致的文件，详见上文记录。CI 使用 Go 1.26.x，其结果单独核验。本地完整 Compose smoke 尚未执行。
- 证明策略版本升级为 `v1.3.0`。候选识别条件沿用现有规则，新增关联结果由独立证明策略版本标识，`RuleSetVersion` 保持 `v0.6.0`。
- 以 `49b25eee453adbbd3ecd69363391b5285464795b` 为基线复核五个文件，规范和本切片需求复核均未发现阻塞问题。完整 Issue #17 验收、远程必需 CI 与人工 Review 分别跟踪。

## 内存增长后重启证明切片

本轮实现 Issue #17 已有 `oom_or_restart_after_growth` 的重启分支。复用已校验的 Runtime 内存趋势、启动时间变更和生命周期日志，将同一 host/service/environment/mappingVersion/container 的三份证据组成整体见证。三个观测窗必须相交，增长的三个连续严格递增样本必须全部位于共同窗口，并严格早于启动变更与日志事件。启动时间与日志时间沿用五分钟相关限制。该结果仅证明增长后观察到重启信号，内存泄漏原因、OOM、发布关联和健康对照继续保留不确定性。

1. 在 `internal/diagnosis/memory_restart_test.go` 通过 `Analyze` 添加正例和边界回归，覆盖缺来源、错容器/主机/服务/环境/映射、时间倒置/交叉/不相交、来源不可用、部分证据降级、完整见证优先和输入顺序稳定性，先确认正例因义务缺失而失败。
2. 在 `internal/diagnosis/rules.go` 复用现有解析结果，构建三证据见证并整体选择 COMPLETE 或 PARTIAL 引用。容器内存候选分组补入 environment，避免跨环境聚合。最低内存义务继续只引用增长证据，新增引用进入支持证据清单。
3. 将 `internal/diagnosis/proof.go` 策略版本升至 `v1.4.0`。候选作用域分组改变，规则版本升至 `v0.7.0`。现有 JSON、数据库和查询接口继续兼容。
4. 执行 diagnosis RED/GREEN、race、Go vet/test/build、前端检查、夹具检查、gofmt/diff/gitleaks，并独立交给 code-review 检查，再提交 Draft PR。按实际环境记录数据库/Compose 与远端 CI 证据。

不增加依赖、迁移、配置和外部操作。回滚为 revert 本切片 Commit。仍使用 `Refs #17`，M3，`type:feature`、`high`、`area:backend`、`area:agent`，风险来自置信评级行为变化。

本轮裁决为用启动时间序列中的前一启动值界定增长所属实例。增长首样本必须不早于该启动值，防止将更早一次实例的增长关联到后续重启。仅本证明保守拒绝重复内存采样时间，现有最低增长信号保持原有行为。

### 本切片验证结果

- 新增证明正例先因 `oom_or_restart_after_growth` 为 `missing` 失败。实现后覆盖三源关联、作用域、时间窗口、实例边界、完整度与稳定排序的 diagnosis 测试通过。
- 独立复核发现旧启动值可能晚于自己的采样时间，新增 `future previous start` 回归先复现错误的 `MEDIUM`。共享启动时间解析器现已拒绝此类样本，回归和完整 diagnosis 测试通过。
- Go 1.26.5 执行 `make fmt-check vet test build` 与 `go test -race ./internal/diagnosis -count=1` 通过。`make web-check` 通过，包含 57 条 Vitest 测试与生产构建，保留既有大于 500 KiB 的 chunk 警告。
- `make case-check demo-artifact-check dev-script-check` 通过，包含一条评测用例、93 条演示产物测试与启动脚本检查。`git diff --check` 和 `gitleaks dir --no-banner --redact` 通过。
- 隔离 PostgreSQL 17 上执行 `go test ./internal/store ./internal/api ./migrations -count=1` 通过，临时容器已清理。本地完整 Compose smoke 尚未执行，远程 CI 与人工 Review 在 PR 中单独跟踪。
- 当前生命周期采集器输出 PARTIAL，实际链路仍为 LOW。合成 COMPLETE 三源见证仅升至 MEDIUM；OOM、内存泄漏机制、部署因果和完整 Issue #17 验收仍待后续交付。
- 独立 code-review 复审结论为 Approve，原时序 blocking 已关闭；共享解析器的内存证明和重启候选两个消费路径均已复核。该 AI 复审作为补充，人工 Review 在 PR 中继续跟踪。

## 配置键日志证明切片

本轮继续 Issue #17，落实 Proposal #1 第 7.5 节日志定位配置键的义务。复用已授权 loki.service.config_errors.v1 Evidence 和现有候选作用域，仅识别完整日志行中的明确错误格式，例如 configuration error: missing key "DB_HOST" 与 configuration error: invalid value for key "DB_PORT"。键限制为 1–128 位 ASCII 标识符。未知格式、裁剪、脱敏占位、越窗与错误数据包装保持缺失。只记录证明 Evidence ID，通过原始 Evidence 核验键名。该窄格式为本切片裁决，其他日志格式后续扩展。

1. 新增 internal/diagnosis/configuration_key_test.go，通过 Analyze 覆盖明确键、泛化错误、注入文本、无键、脱敏、裁剪、包装、时间窗、完整度、错服务和顺序稳定性，先确认正例失败。
2. 修改 rules.go，接入 configuration_key_identified，固定格式识别，完整证据优先，否则使用 PARTIAL。保留最低日志候选及部署/依赖缺口。
3. proof.go 策略版本升至 v1.5.0。候选条件与 JSON 契约兼容，无迁移、依赖和外部查询变更。回滚为 revert 本次提交。
4. 执行 diagnosis/race、Go 1.26.5 fmt/vet/test/build、前端及脚本检查、diff/gitleaks，独立 code-review。提交 Draft PR，Refs #17，M3，type:feature/high/area:backend/area:agent。本地 Compose 与远程 CI 分别记录。

配置 Diff、部署时序、依赖/网络反证及整体 Issue 验收仍待后续交付。单一 Loki 家族保持 LOW。

### 本切片验证结果

- 新增 Analyze 正例先因 configuration_key_identified 为 missing 失败，实现后 diagnosis 全包及 race 通过。独立复审发现全局大小写折叠会接受 Unicode Kelvin sign 与 long s，新增四个回归先复现误判，再将大小写忽略限定到错误描述词组，ASCII 键段维持严格匹配。
- Go 1.26.5、GOCACHE=/tmp/relythra-go126-cache 执行 make fmt-check vet test build 与 go test -race ./internal/diagnosis -count=1 均通过。
- make web-check 通过，包含 57 条 Vitest 测试和生产构建，保留既有 chunk 大于 500 KiB 警告。脚本命令首次因宿主 Go 缓存权限失败，设置上述临时缓存后 make case-check demo-artifact-check dev-script-check 通过，包含一条评测用例与 93 条演示产物测试。
- Kiri 独立 PostgreSQL 17 容器上运行 go test ./internal/store ./internal/api ./migrations -count=1 通过，容器已停止并自动删除。本地完整 Compose smoke 尚未执行，远端必需 CI 与人工 Review 单独跟踪。
- git diff --check 与 gitleaks dir --no-banner --redact 通过。配置识别仅支持计划中明确的整行格式，未识别的日志继续报告键名证明缺失。

## 配置变更 Diff 匹配切片

本切片继续 Issue #17，尝试满足配置故障的高置信义务 `matching_configuration_change`。只有同时具备同一 Investigation、同一服务范围的配置错误日志、GitHub Commit Diff 与 Deployment Evidence，且 GitHub Evidence 的 `deployment_event_id`、`deployment:<event-id>` 独立组、Commit SHA 和 Deployment Evidence 一致时，才评估键匹配。部署开始时间必须早于或等于明确配置错误日志时间。Diff Evidence 必须为 COMPLETE，包含未截断、GitHub 来源标记有效的整体 Diff，且没有 `partial`、`truncated`、缺失 PR、PR 截断、warning、omitted file 或被截断文本标记。任何一项缺失均保持义务 `missing`。

Diff 支持 `.env`、`.env.*`、`.yaml`、`.yml`、`.toml`、`.ini`、`.conf`、`.properties` 的受限平坦配置子集。每份文件必须只有一个从文件开头（旧、新起点为 0 或 1）开始的 hunk，且只含新增/删除的空行、整行注释或无缩进的简单标量赋值。键限 ASCII 字母/下划线开头，后续仅字母、数字、下划线与连字符。YAML 仅接受带空白分隔的 `key: value`，值限 ASCII 字母/下划线开头的纯字符串，后续仅字母、数字及 `_./@%-`，排除不区分大小写的 `y/n/yes/no/true/false/on/off/null` 隐式类型词；TOML 仅接受 `key=value`，值限无转义的简单双引号 ASCII 字符串、`true`/`false` 或最多 18 位的非负十进制整数，除 `0` 外不得有前导零。字符串内容限字母、数字、空格及 `_./:@%-`；单引号、转义、浮点、带符号整数及其他 TOML 语法保持缺失。YAML 与 TOML 整行注释以 `#` 开始，`;` 行不属于受支持语法。其他格式的值限无引号的字母、数字及 `_./:@%-`。任一 context 行、section、嵌套、多行值、复杂语法或后续 hunk 都使该文件无法证明；同值移动和涉及 `[REDACTED]` 值的键保持缺失。提交信息、PR 标题和普通文本提及不能满足义务。这是避免把字符串正文和 section 内键当作裸键的保守选择，普通局部 Diff 可能因此无法证明，需要后续完整配置语义支持。

实现涉及 `internal/diagnosis/rules.go`、`internal/diagnosis/proof.go`、`internal/diagnosis/configuration_change_test.go`、`internal/diagnosis/proof_test.go` 与本计划。`Analyze` 入口覆盖有效匹配、键不匹配、普通提及、错服务/部署事件、部署晚于错误、PARTIAL/缺失/截断/warning/来源包装无效及输入顺序稳定性。完整三方证明可使候选达到 MEDIUM，依赖/网络替代解释义务仍缺失，HIGH 保持不可达。证明包含日志、Diff 和部署的 Evidence 引用，策略版本为 `v1.6.0`。高置信纯内核测试仅调整本义务的 fixture 来源为 GitHub，以覆盖独立来源要求。

### 执行记录与裁决

- GitHub 连接器在脱敏前计算 Diff 摘要与原始长度，持久化内容已脱敏。真实归一化路径回归先复现用安全文本重新验原始摘要导致误拒绝，再改为验证摘要格式与来源元数据，测试通过。原始摘要仅保留来源追溯用途。
- Hunk 内容伪装 `+++ b/.env` 的回归先失败，再限定文件头仅在 hunk 外解析。独立审查另发现 section 和多行字符串误判，新增六项 Analyze 回归分别确认 RED，收窄为上述初始平坦 hunk 后全部 GREEN；八种扩展名的表驱动用例覆盖新增、删除、冒号赋值、多个 hunk、嵌套、引号和重复改键。
- 本切片无迁移、配置、依赖或新增外部副作用，回滚为 revert 本次 Commit。Draft PR 归属 M3，使用 `Refs #17`。完整 Issue 验收仍需其他故障类别、反证和领域评审。

### 本切片验证

- Go 1.26.5 配合 `GOCACHE=/tmp/relythra-go126-cache` 执行 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 全部通过，包含一条评测用例、93 条演示产物测试和启动脚本检查。`go test -race ./internal/diagnosis -count=1` 通过。
- `make web-check` 通过，57 条 Vitest 测试及生产构建通过，保留既有的大 chunk 提示。`git diff --check` 与 `gitleaks dir --no-banner --redact` 通过。
- 本轮未执行 PostgreSQL 集成环境和完整 Compose smoke，普通 Go 测试中的环境依赖用例可能跳过。远端 Backend、Frontend、Compose smoke 与人工 Review 在 PR 中单独跟踪。

### TOML 评论修复

- 评论复现了 TOML 裸字符串和冒号赋值错误满足 `matching_configuration_change`。本轮修改 `internal/diagnosis/rules.go` 的格式分流及 `internal/diagnosis/configuration_change_test.go`，先以解析器与 `Analyze` 回归验证失败，再按上述 TOML 安全子集收紧规则。额外覆盖前导零、超长整数、转义、分号行、大小写扩展名与脱敏值。
- 为保持词法比较可验证，本轮仅支持规范表示的字符串、布尔和有界非负整数，其他合法 TOML 形式也保守返回缺失。验证使用完整诊断包、`make fmt-check vet test build case-check demo-artifact-check dev-script-check`、诊断包 race 检查及 `make web-check`，远端三项必需 CI 另行确认。回滚通过撤销本轮提交完成。
- 上述 TOML 失败用例在修复后全部通过。使用已安装的 Go 1.26.5 运行上述后端检查及诊断包 race 检查通过，包含 94 条演示产物测试。前端 57 条测试与构建、`git diff --check` 和脱敏 gitleaks 扫描通过。本机默认 Go 1.27 的格式检查会报告两处既有格式差异，改用 CI 对应工具链后通过。本轮 PostgreSQL 集成与完整 Compose 验收由远端 CI 单独取证。

### YAML、文件类型与部署更正快照评论修复计划

1. 在 `internal/diagnosis/configuration_change_test.go` 增加 YAML 非法标量、真实 Git 符号链接 Diff 与同事件 PARTIAL 更正快照的回归，先运行诊断包验证失败。覆盖普通文件、其他事件及其他服务的对照，避免扩大冲突作用域。
2. 修改 `internal/diagnosis/rules.go`。YAML 收紧为 ASCII 字母/下划线开头的受限纯字符串，排除隐式布尔/null 词及分号注释；其他值保持缺失。文件模式头只允许普通文件 `100644`/`100755`，符号链接或其他模式整份文件保持缺失。先按事件归组全部同服务部署快照，再检查唯一快照的完整性、状态和一致性，阻止更正记录被提前过滤。
3. 运行诊断包及 race、Go 1.26 格式/vet/全量测试/构建、脚本与评测检查，检查 diff 和敏感数据。前端沿用本轮已通过验证，最终提交的三项远端 CI 另行取证。提交后逐条回复评论、回读线程与 PR 元数据。回滚为撤销本轮独立修复提交，无迁移、依赖或外部写能力。

裁决采用保守子集。YAML 的数字、带冒号的值、特殊指示符开头值及隐式类型词暂不证明；同事件重复快照即使内容一致也继续沿用既有保守缺失规则。无需引入完整 YAML 解析依赖或新的部署版本选择策略。

执行记录显示三类问题均有修复前失败的回归，修复后完整诊断包通过。符号链接夹具由本机隔离临时 Git 仓库实际生成，覆盖新增、修改、删除和转普通文件，普通及可执行文件为正向对照。部署更正覆盖 PARTIAL/SOURCE_CONFLICT、COMPLETE 冲突、PARTIAL 不同 Commit、输入顺序稳定性及其他服务/事件对照。同事件快照的完整性、状态和来源一致性检查统一移到唯一性判断之后。文件模式头无论旧、新、增、删或 index，只要存在非普通文件模式即保持缺失。

本轮 Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 全部通过，包含 94 条演示产物测试；`go test -race ./internal/diagnosis -count=1`、`git diff --check` 和脱敏 gitleaks 扫描通过。三个新增问题的集成回归在修复前均错误产生证明，修复后保持 LOW。前端本轮较早的 57 项测试及生产构建已通过，本次追加只修改后端与计划文件。最终追加提交的远端 CI 单独确认。

独立复查发现真实 Git 将普通文件转符号链接拆成同路径的删除与新增两个区块，逐区块收集会残留普通文件删除的键。新增真实双区块及反向顺序回归，两者修复前均错误升至 MEDIUM。裁决改为先按文件路径暂存键和非普通模式拒绝标记，结束后仅合并全路径合格的键，保留其他普通配置文件的贡献。回滚仍为撤销本轮独立提交。

双区块修复后再次运行完整诊断包、上述 Go 全量检查与诊断 race 检查全部通过，94 条演示产物测试及 diff/gitleaks 检查通过。独立 code-review 复查路径聚合、YAML 与部署快照变更，四组针对性回归通过，未发现新增 blocking。远端 CI 对最终提交另行核验。

## 宿主机资源证据质量修复切片

本轮从已合并 PR #135 的 `2c409c1` 继续 Issue #17 的部分失败与时间冲突边界。`hasHostResourceTrend` 目前仅检查实体和样本趋势，忽略宿主机观测的 `clock_skew` 与 Measurement 的 `empty/stale/partial` 标记，使不完整或过期观测仍能满足最低资源压力义务。修复复用已有字段和共享趋势入口，无需新增抽象或依赖。

1. 新增 `internal/diagnosis/host_resource_quality_test.go`，通过正常 `Analyze` 入口对 CPU、可用内存和负载逐一注入上述四种质量问题，覆盖 COMPLETE/PARTIAL Evidence，并断言不生成资源候选且存在对应趋势缺口。加入有效与无效多观测对照、旧数据缺省字段兼容，以及 `evidence.FromRuntimeResult → Analyze` 的实际归一化回归。先运行新增测试，确认失败来自错误生成候选。
2. 修改 `internal/diagnosis/rules.go` 的共享宿主机趋势函数，在读取样本前跳过带上述质量标记的观测。Evidence 自身 PARTIAL 仍可承载可用的单项观测，保留其 LOW 限制。候选识别行为变化，将 `RuleSetVersion` 升至 `v0.8.0`，证明目录和 `ProofPolicyVersion` 保持现有版本。
3. 运行 diagnosis 全包与 race、Go 1.26.5 的格式/vet/test/build、脚本/评测和前端检查、diff/gitleaks，再交独立 code-review。提交 Draft PR，使用 `Refs #17`、M3、`type:fix`、`high`、`area:backend`、`area:agent`，回读元数据并核验最终 HEAD 远端必需 CI。

本切片只收紧宿主机证据可用性，不新增证明项。JSON、数据库、部署配置和外部只读查询契约兼容，无迁移。回滚点为撤销本切片 Commit。四类故障的全部高置信证明、反证接入与领域评审仍待交付，Issue #17 保持开放。

分支记录显示 PR #135 来源分支已由远端删除，main 树与本地旧分支完全一致。该 PR 使用 squash 合并，本地 `git branch -d` 因缺少祖先关系拒绝删除。按仓库禁止 `-D` 的规定保留该本地引用，后续由维护者确认 squash 分支清理方式。

2026-12-15 验证记录如下。

- RED 在旧实现上复现 24 个模板/质量标记/完整度组合和 3 个实际 Runtime 归一化场景错误生成候选，日志保存在本地 `/tmp/relythra-host-quality-red.log`。GREEN 已通过 diagnosis 全包与 race。测试预期的内存缺口名称经现有契约核对为 `host_memory_available_metric_trend`。
- 使用 Go 1.26.5 执行 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 成功，包含 1 个评测案例与 94 个 Python 测试。本地未设置集成测试数据库 URL，PostgreSQL 集成验证由远端 Backend CI 执行。
- `make web-check` 成功，57 个 Vitest 用例通过。Vite 仍提示已有的大于 500 kB 的图表分块。
- `git diff --check` 和 `gitleaks dir --redact --no-banner internal/diagnosis` 成功。远端三项必需 CI 与人工 Review 按 PR 最终 HEAD 单独核验。
- 本地 `docker info` 找不到默认 socket；`make compose-config` 因 Docker CLI 未加载 Compose 插件而失败。当前环境未执行本地 Compose smoke，相关端到端结果须依据远端 CI。

## 宿主机资源作用域隔离与确定性选择切片

本轮继续 Issue #17。宿主机 CPU、可用内存和负载 Evidence 目前按 `host_id` 与模板各保留一条记录，可能把不同服务、环境、Runtime、映射版本或底层来源的观测拼成一个三指标见证，并且结果依赖输入顺序。该行为会把跨作用域的相关性误报为宿主机资源压力。

1. 在 `internal/diagnosis/rules_test.go` 增加带 Runtime、服务、环境、映射版本和底层来源的作用域回归，先验证不同作用域不能混合、同一作用域的输入排列保持相同结果、完整三指标见证优先于部分见证，以及旧的仅模板元数据仍保持兼容。
2. 修改 `internal/diagnosis/rules.go`。用宿主机、Runtime、服务、环境、映射版本和底层来源组成作用域键。每个作用域和模板保留所有趋势候选，不再按输入顺序覆盖。对同一作用域枚举三指标组合，重新检查共同时间窗口，按完整度、证据 ID 和时间边界进行稳定排序，选出一个最佳一致见证；宿主机最多生成一个候选，不能跨作用域拼接。保留现有 LOW 置信度和缺失义务，不把元数据一致性当作高置信证明。
3. 运行诊断包红绿回归、race、Go 1.26.5 全量检查、脚本/评测检查、差异检查和脱敏 gitleaks。无迁移、依赖、配置或外部写能力，回滚为撤销本次提交。Issue #17 的其他故障矩阵、反证和领域评审继续保持未完成。

本切片将 `RuleSetVersion` 从 `v0.8.0` 升至 `v0.8.1`，用于标识宿主机资源候选选择语义变化；证明目录版本保持不变。

### 执行记录

- 计划阶段确认旧 Evidence 仅含 `template_id` 与 `template_version`，其作用域字段缺省时归入统一 legacy 作用域，保证已有测试和历史数据兼容。
- 计划阶段确认实际 Runtime 归一化会写入完整作用域元数据，因此新逻辑可以在诊断共享层隔离服务、环境、Runtime、映射版本和底层来源。
- 新增五组作用域回归，分别覆盖 Runtime、服务、环境、映射版本和底层来源不一致。新增重复见证回归验证 COMPLETE 三指标优先于 PARTIAL 三指标，反转 Evidence 输入后候选和支持 Evidence ID 保持一致。
- 旧实现先在新增回归中错误生成跨作用域候选，并在反转输入时选择不同完整度的支持 Evidence。作用域分组与确定性见证选择实现后，诊断全包和 race 均通过。
- 本地验证：`GOCACHE=/tmp/relythra-go126-cache go test ./internal/diagnosis -count=1` 与 `go test -race ./internal/diagnosis -count=1` 通过，`git diff --check` 和 `gitleaks dir --redact --no-banner .` 通过。
- `make vet test build case-check demo-artifact-check dev-script-check` 在当前受限环境中未完成。部分 Go 测试因 `httptest` 绑定 IPv6 loopback 被环境拒绝，失败发生在未修改的连接器、Probe 和 Demo 测试；诊断包本身通过。`make fmt-check` 还会报告两个既有未修改文件 `internal/evidence/loki_test.go` 与 `internal/store/loki_evidence_integration_test.go` 的格式差异。

## 宿主机共同窗口测试稳定性修复切片

2026-12-15 从已合并 PR #137 的 `adf15e7` 开始基线验证时，诊断包出现间歇失败。`ruleHostResourceEvidence` 遍历 Go map 生成 Evidence，`TestAnalyzeHostResourcePressureReportsTrendsMissingInCommonWindow` 却按 `index == 0` 决定哪份证据包含窗口外增长。只有第一份恰好为 CPU 时，其输入才与断言一致。基线单次运行失败，随后对该用例执行 `-count=20` 再次复现多次失败。

本轮裁决先交付这个测试缺陷修复，内存增长与部署关联证明继续保留为 Issue #17 的后续范围。实现复用已有模板元数据与夹具，业务规则、证明目录、公共 API 和数据库的变更不在本切片范围。

1. 修改 `internal/diagnosis/rules_test.go` 中的共同窗口趋势用例。按固定模板识别被测指标，为 CPU、可用内存、负载分别构造只在共同窗口外存在趋势的输入；每种输入枚举三份 Evidence 的全部六种排列，断言 `INCONCLUSIVE`、无候选及对应指标的共同窗口缺口。增加共同窗口内趋势成立的正向对照，并比较所有排列的完整结果。
2. 检查同一夹具的其他调用。仅在需要按指标选取时使用模板元数据，保留与指标身份无关的数组操作。夹具保持 map 的无序性，避免通过固定顺序掩盖依赖。
3. 执行诊断包及 race、Go 1.26.5 的格式/vet/test/build、脚本/评测检查和前端检查，运行差异与脱敏凭据扫描。对新用例实施临时变异验证，确认取消共同窗口趋势检查时三个负例都会失败，恢复后重新检查。
4. 普通 PR 使用 `Refs #17`、M3、`type:fix`、`low`、`area:qa`。风险为 low，因为改动仅涉及测试与本计划；父 Issue 的 high 风险涵盖完整置信引擎。最终回读远端元数据与 CI。回滚点为撤销本次提交。

### 执行与验证记录

- 旧用例在基线全包与随后 20 次指定运行中均出现失败。修复后指定用例连续运行 100 次通过，四组场景各执行六种排列，共验证 2400 次 Analyze 调用。完整结果在每种排列之间一致。
- 临时把共同窗口检查改为检查各自原始窗口，CPU、可用内存和负载三个缺口回归分别失败，正常对照通过。随后恢复生产文件并确认与基线无差异，再运行上述 100 次检查、完整诊断包及 race，均通过。该变异仅用于本地验证。
- Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，包含一条评测案例、94 条 Python 测试与本地启动脚本检查。前端 `npm ci` 和 `make web-check` 通过，57 条 Vitest 用例及生产构建成功，Vite 保留现有的大分块提示。`git diff --check` 与 `gitleaks dir --redact --no-banner .` 通过。
- 本地本轮未配置集成测试数据库，也未运行完整 Compose smoke。远端 Backend 的数据库验证和 Compose smoke 按最终 PR HEAD 单独取证，人工 Review 仍需维护者完成。
- 按 code-review 的规范与需求两轴自查，冻结范围仅为 `rules_test.go` 与本计划。模板身份、时间窗、指标方向、全部排列与正常对照符合本切片验收，未发现需要扩大修复范围的问题。该自查不构成人工批准。


## 内存增长与部署时序证明切片

本轮从 PR #138 合并后的 main 继续 Issue #17，交付 `growth_started_after_deployment` 的保守证明。复用既有 Runtime 内存与启动时间固定模板、Deployment Evidence 和 Investigation 注册上下文，通过诊断共享层实现，无新增依赖、迁移、查询或外部写能力。

1. 在 `internal/diagnosis/rules.go` 定义可选的可信服务作用域输入，包含 Investigation、项目与服务 UUID、服务 slug 和环境。API 与 Worker 只能从 MATCHED 的注册上下文构造它。历史调用缺省该输入时继续生成原有候选，本项证明保持 missing。
2. 新增 `internal/diagnosis/memory_deployment_test.go`，通过 Analyze 验证正向证明包含完整见证，反向覆盖缺基线、发布前增长、跨发布增长、启动时间变化、重复时间点、错误作用域、PARTIAL、重复部署快照与多部署，并验证输入顺序稳定性。先运行正向用例，确认因证明仍 missing 失败。
3. 新增 `internal/diagnosis/memory_deployment.go`。仅接受单一完整 Runtime 内存见证和同作用域完整启动时间见证，同一容器在每个内存采样点都有相同且早于基线的启动时间采样。发布前至少三个内存样本必须相等，发布期间所有样本保持该基线；发布完成后至少三个样本，首个仍为基线，随后严格增长。这里证明采样中观察到的增长顺序，采样间隙与代码因果继续作为未知项。容器替换导致缺少同容器基线时保持 missing。
4. Deployment Evidence 通过可信 UUID 关联服务，并验证项目、环境、COMPLETE、已完成 SUCCEEDED、MATCHED、无来源冲突和正确独立组。同服务快照先按事件归组，包含 PARTIAL/EXPIRED 更正后再检查唯一性；同项目环境存在多个部署事件时保持 missing，避免随意选择最近发布。缺少作用域字段的历史部署数据不能建立此证明。内存和启动时间来源都校验固定模板、映射版本、宿主机、Runtime 和底层来源。
5. 在 `internal/api/diagnosis_handler.go` 和 `internal/worker/collection.go` 传递可信注册作用域，API 读上下文失败时返回稳定服务端错误；截断时间线保持提前返回。补充 API 正向及缺少/冲突上下文回归。调整 `proof.go` 的证明来源允许 prometheus，并升级策略版本至 v1.7.0，规则版本升至 v0.9.0。
6. 运行诊断包红绿与 race、Go 1.26.5 全量检查、前端、脚本/评测、diff 和脱敏凭据扫描，按可用环境执行数据库集成。按 code-review 复查实际 diff。普通 PR 使用 Refs #17、M3、type:feature、high、area:backend、area:agent，回读远端元数据并分别报告 CI 和人工 Review 状态。

本切片满足的是时序关联义务。健康对照、流量替代解释和内存泄漏代码机制仍待后续实现，HIGH 保持不可达，Issue #17 保持开放。无配置或 schema 变更，回滚为 revert 本次提交。

### 本切片执行与验证记录

- 正向 Analyze 用例在实现前因时序证明 missing、候选 LOW 失败，实现后证明引用内存、启动时间与 Deployment 三份 Evidence，并达到 MEDIUM。反转 Evidence 顺序后完整结果一致。API 用例使用真实 Runtime 与 Deployment 归一化器构建输入，先因未传可信上下文失败，接入后通过。
- 反向覆盖缺上下文、错误作用域、缺基线、既有增长、发布期间增长、重复时间点、容器重启、启动时间覆盖缺口、未知 Runtime、零启动时间、映射/容器不匹配、重复观测、失败/未完成/冲突部署、多部署与不完整更正。对重复内存快照及缺作用域的第二次部署实施临时变异，移除相应唯一性保护后两个回归用例均失败，恢复后通过。
- Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，包含一条评测案例、94 条 Python 测试和启动脚本检查。诊断/API/Worker 的 race 检查通过。`make web-check` 通过，包含 57 条 Vitest 用例、lint、类型检查与生产构建，保留既有 Vite 大分块提示。
- 在 Kiri 中创建独立、随机回环端口的 PostgreSQL 17 容器，配置 `RELYTHRA_TEST_DATABASE_URL` 后执行 `go test ./internal/store ./internal/api ./migrations -count=1`，均通过。测试后容器已停止并自动删除，未使用共享数据库或数据卷。
- `git diff --check` 与 `gitleaks dir --redact --no-banner .` 通过。按 code-review 自查规范与需求两轴，范围为本计划、共享诊断规则、API/Worker 传参及对应测试。可信作用域仅取注册上下文，完整/唯一见证和固定模板限制符合本切片范围。
- 发布前基线采用样本精确相等，发布后增长采用严格递增。有噪声的曲线仍可能保持 missing。要求同一容器跨发布的启动时间历史，新建或替换容器缺基线时同样保持 missing。采样间隙和发布代码因果继续未知。
- 本地本轮未运行完整 Compose smoke。远程 Backend、Frontend、Compose smoke 和人工 Review 按最终 PR HEAD 单独取证。本切片保持 Refs #17，Issue 整体仍有四类完整证明、反证和健康/流量替代解释等待交付。

## 内存候选的服务流量替代解释检查切片

本轮从 PR #139 合并后的 `3fd388a` 继续 Issue #17。基线诊断包通过。现有请求速率固定模板按路由聚合，会丢掉响应标签中的服务和环境；证据目前也未保存这两个查询参数。本轮先补齐由已校验查询产生的作用域元数据，再接入 `traffic_spike_checked`，复用已有标准库、固定模板和部署时序见证。

1. 修改 `internal/connector/prometheus/client_test.go`，通过实际受控 HTTP 查询验证路由聚合结果仍携带来自请求的服务和环境；修改 `internal/evidence/prometheus_test.go` 验证归一化保留作用域，旧 Result 缺字段仍可读取。先执行新增测试观察元数据缺失失败，再在 `client.go` Result 与 `internal/evidence/prometheus.go` 的查询元数据中增加可选 `service/environment`。字段来自已校验查询，不从响应标签或任意查询文本推断。
2. 新增 `internal/diagnosis/memory_traffic_test.go`，通过 Analyze 先验证完整稳定流量应满足证明项而当前返回 missing。覆盖缺失可信作用域、旧元数据、错误服务/环境/实体/来源/模板/单位/查询类型、部分或过期证据、警告、重复快照、重复路由/时间戳、非均匀网格、缺采样、范围不覆盖、基线变化与增长期间流量上升。正向验证零流量、下降流量、多路由、乱序样本与 Evidence 排列的稳定性。
3. 新增 `internal/diagnosis/memory_traffic.go`。本切片仅在原始内存候选已经具备唯一完整的部署时序见证时检查流量，沿用该见证的容器身份、平坦基线、增长起点与可信注册作用域。要求唯一同服务 UUID、服务 slug、环境的 COMPLETE 请求速率 range 证据，固定模板 v1、正确单位/独立组且无警告。每条路由在整个内存采样范围具备相同、等间隔且无缺点的网格，步长不大于内存样本最小间隔，时间范围覆盖全部内存样本；每个内存时间点必须落在网格中。内存开始上升前，各路由至少三个流量样本精确相等，之后每个样本不高于该基线。新路由缺基线、任一路由上升、重复更正或数据缺口保持 missing。
4. 修改 `rules.go` 在证明装配前保留原始内存候选，用它计算流量见证，随后把请求速率 Evidence ID 加入证明和候选支持引用。其他 Prometheus 指标仍只计同一来源族。`RuleSetVersion` 升至 v0.10.0，`ProofPolicyVersion` 升至 v1.8.0。新增 `internal/api/memory_traffic_test.go` 使用真实 Prometheus/Runtime/Deployment 归一化与正常诊断 API 验证证明和深链引用，Worker 现有持久化测试验证作用域端到端保留。
5. 使用 Go 1.26.5 执行红绿、diagnosis/API/Worker/连接器/归一化测试与 race、`make fmt-check vet test build case-check demo-artifact-check dev-script-check`、`make web-check`、diff 与脱敏 gitleaks。按可用 Kiri 环境执行独立 PostgreSQL 集成；完整 Compose smoke 与远端三项必需 CI 分别记录。按 code-review 对冻结 diff 做规范与需求双轴复查。普通 PR 使用 `Refs #17`、M3、`type:feature`、`high`、`area:backend`、`area:agent`、`area:connector`。

裁决采用无容差的保守采样规则，避免未经产品确认引入突增百分比阈值。该义务描述同服务各路由已观察的五分钟平均请求速率，采样间短峰、请求成本变化和容器间负载倾斜仍是未知项。流量上升作为尚未排除的替代解释保留 missing，不直接判定内存泄漏被反证。健康对照等高置信条件仍待交付，Issue #17 保持开放。

本切片风险 high，因为新增诊断证明并扩展持久化 JSON 元数据。现有证据缺作用域时保守缺失，现有消费者忽略新增可选字段；无 schema 迁移、依赖、配置、查询授权或部署拓扑变更。回滚为撤销本切片提交，新增元数据可留存，旧版消费者继续忽略它。

### 本切片执行与复查记录

- 连接器、归一化和 Analyze 正向测试在实现前分别因查询作用域为空、持久化作用域缺失和流量证明 missing 失败。重复快照中同 UUID、同环境、冲突服务名的回归也先观察到误判 satisfied，修正后通过。正反向用例反转 Evidence 顺序后完整结果一致，API 验证支持引用可通过 Evidence 详情端点核验。
- 临时移除流量上升拒绝条件后，`TestAnalyzeMemoryTrafficRequiresCompleteScopedCoverage/traffic_increases_with_memory` 失败，显示不应成立的 satisfied；恢复条件后全部 `TestAnalyzeMemoryTraffic` 通过。临时变异已恢复。
- Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，包含一条评测案例、94 条 Python 测试与启动脚本检查。`make web-check` 通过，包含 57 条 Vitest、lint、类型检查和生产构建，仍有既有 Vite 大分块提示。diagnosis、Prometheus 连接器、evidence、API、Worker 的 race 检查通过。补充输入乱序和 Evidence 深链断言后，API 与 diagnosis 包再次通过。
- 在 Kiri 中创建独立 PostgreSQL 17 容器，使用随机回环端口且没有共享挂载。配置 `RELYTHRA_TEST_DATABASE_URL` 执行 `go test ./internal/store ./internal/api ./internal/worker ./migrations -count=1` 通过。容器已停止并自动删除，清理后容器查询为空。本轮本地未执行完整 Compose smoke。
- 按 code-review 自查规范与需求两轴，基线为 `3fd388a`，包含所有新增未跟踪文件。规范轴检查固定模板、可信作用域、JSON 兼容性、结果有界、独立性计数和只读边界；需求轴核对 Issue #17 的替代解释、引用、部分失败和确定性范围，自查未发现阻塞项。该自查仍需人类 Reviewer 复核。
- `git diff --check` 与脱敏 gitleaks 扫描通过。远程 Backend、Frontend、Compose smoke 与人工 Review 按最终 PR HEAD 分别取证。继续使用 `Refs #17`，四类完整证明、显著反证和健康对照等整体范围保持开放。

### PR #140 时间精度复查计划

自动评审指出三位小数的 Prometheus 查询边界与 float 秒解析生成的纳秒时间不一致。先通过受控 HTTP 响应回显小数秒查询边界，复现 128ns 等偏差，并对 Runtime 结果边界补失败回归。修改 `internal/connector/prometheus/client.go`，让传输边界、Result 边界及响应样本统一为毫秒精度。修改 `internal/connector/runtime/collector.go`，在校验原始有效窗口后采用相同的毫秒边界并再次确认窗口有效，保证 Runtime Evidence 窗口与底层指标一致。在现有诊断流量测试补小数秒网格，验证连接器规范化后的采样输入。验证 Prometheus/Runtime/diagnosis/evidence/API/Worker 包、race、全量 Go 检查与远端 CI。回滚仍为撤销本 PR，历史 Evidence 保留原值，缺少完整有效见证时继续保守处理。

Prometheus HTTP 回显回归分别复现 `.002Z` 产生 128ns、`.003Z` 产生 64ns、`.123Z` 产生 -192ns 偏差，Runtime 结果边界回归也失败。补充毫秒取整后折叠窗口用例，修复前两个连接器均错误发出查询。修复后查询以整数毫秒序列化、样本按毫秒恢复、结果和 Runtime 窗口同步规范化，原始与有效窗口均执行校验。2ms、2.7ms、123.456789ms 和 999.5ms 跨秒边界的受控 HTTP 回归及 Runtime/diagnosis 目标用例通过。诊断只消费规范化的新样本，历史 Evidence 不修改，原始异常网格仍按证据不足处理。Runtime 底层 Loki 查询同步使用新的毫秒窗口，因此该边界也可能产生小于一毫秒的变化。


精度修复后，Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check`、`go test -race ./internal/diagnosis ./internal/connector/prometheus ./internal/connector/runtime ./internal/evidence ./internal/api ./internal/worker -count=1` 全部通过。Kiri 复用已有 PostgreSQL 17 Alpine 镜像创建随机回环端口且无共享挂载的临时数据库，`go test ./internal/store ./internal/api ./internal/worker ./migrations -count=1` 全部通过，专用容器已停止并自动删除。`git diff --check` 和 gitleaks 脱敏扫描通过。按 code-review 复查精度 delta 的查询校验、窗口折叠、只读与范围约束，保留实际采样缺口拒绝。远端必需检查按修复后的最终 HEAD 继续取证，人工 Review 待完成。

### PR #140 Worker 窗口校验修复计划

CI 运行 `49503162179` 的 Runtime 时间线断言失败，产物显示三份 `invalid_response` 缺口。新评审指出 Worker 以原始纳秒窗口校验已规范化的 Runtime 结果。

1. 在 `internal/worker/collection_test.go` 通过 Process 入口固定小数秒告警和时钟，模拟连接器返回毫秒窗口，断言八份 Runtime Evidence 在完成租约前持久化。覆盖向下取整、跨秒进位、两小时裁剪及取整后跨采样点的预算边界，同时确认真正偏移的结果仍写缺口。先运行回归观察失败。
2. 在 `internal/worker/collection.go` 的 Runtime 请求边界统一采用 UTC 毫秒时间，先裁剪原始窗口，再按有效窗口计算固定模板预算，并使用请求边界严格校验结果。复用标准库时间操作和既有预算函数。
3. 运行 Worker 回归、受影响包与 race、Go/脚本检查、隔离 PostgreSQL 集成与凭据扫描。提交到现有 PR，逐条回复两条评审意见，更新验证记录，等待最终 HEAD 三项必需 CI 的终态。

此修复沿用本 PR 的 high 风险，历史 Evidence 保留原值。回滚可单独 revert 本次修复提交，整项回滚撤销本 PR 全部提交。

新增 Process 回归先复现四组有效窗口均丢失全部八份 Runtime Evidence，转成三份缺口。实现后小数秒、跨秒进位、两小时裁剪和有效采样预算用例通过，偏移 1ms 的结果仍记录三份 `invalid_response` 缺口。将预算计算临时改回原始窗口后，预算用例因 4 个点不等于有效窗口所需的 5 个点失败，恢复实现后通过。

Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check`、diagnosis/Prometheus/Runtime/evidence/API/Worker 的 race 均通过，调整预算用例后再次运行完整检查和 Worker race，通过。Kiri 临时 PostgreSQL 17 Alpine 无共享挂载，随机回环端口，`go test ./internal/store ./internal/api ./internal/worker ./migrations -count=1` 通过，专用容器已停止并自动删除。`git diff --check` 与 gitleaks 脱敏扫描通过。按 code-review 复核此次三个文件的 delta 和连接器规范化调用，规范与需求两轴未发现新增阻塞项，人工 Review 仍待完成。完整 Compose smoke 以本次修复后的远端最终 HEAD 取证。

## Runtime 查询步长证据贯通切片

本轮从 PR #140 合并后的 `edbad5f` 继续 Issue #17。Proposal 7.5 要求完整的版本、时间、容器状态与宿主机对照。复核后收窄原定 peer 证明范围，仅内存平坦和启动连续不足以满足整个健康对照义务。本 PR 交付采样完整性检查的前提，即实际查询步长的可追溯记录。Issue #17 保持开放，PR 使用 `Refs #17`。

1. 修改 `internal/connector/runtime/collector_test.go`，断言省略 Step 时保留有效默认值 30 秒，显式步长与底层固定查询一致，非法值在查询前拒绝。先复现 Result 丢失步长的失败，再在 `internal/connector/runtime/collector.go` 增加可选 `Step` 并保存校验后的请求值。
2. 修改 `internal/evidence/runtime_test.go`，验证七类指标 Evidence 的 `query_parameters.step`、日志 Evidence 的时间语义、旧 Result 缺步长兼容、非法步长拒绝、重放与不同查询步长的身份区分。先记录失败，再在 `internal/evidence/runtime.go` 为指标参数保留可选步长字符串。零值代表未知，沿用旧 JSON 与内容摘要。
3. 修改 `internal/worker/collection_test.go`，先复现非零返回步长与实际请求冲突时仍保存的错误。`internal/worker/collection.go` 对该冲突写入结构化 `invalid_response` 缺口，兼容缺字段的旧 Result，禁止根据采样间距或当前默认值补填历史步长。
4. 在 `internal/store/runtime_evidence_integration_test.go` 验证数据库中的查询参数、重放幂等与详情读取。更新 README 说明步长来源、旧证据未知和当前证明范围。
5. 执行新增红绿、相关包 race、`make fmt-check vet test build case-check demo-artifact-check dev-script-check`、`make web-check`，使用 Kiri 专用 PostgreSQL 执行数据库集成。执行 diff、gitleaks 脱敏扫描和 code-review 两轴自查，提交普通 PR，设置 M3、现有类型/风险/范围标签并回读远端。远程 CI 单独取证，遵循用户要求不持续跟进。

风险为 high，沿用 Issue #17 的证据链边界，改动涉及持久化 Evidence JSON 和内容摘要。无 schema、配置、依赖或授权变更。新增字段只用于追溯指标查询，根因规则与置信策略版本沿用现值。回滚为 revert 本次提交，已存新增可选字段可保留。完整 peer/宿主机对照、版本差异、显著反证及四类故障整体验收继续作为后续范围。

### 本切片执行与复查记录

- 采集器、归一化器和 Worker 的新增回归先复现步长丢失、非法步长被接受及冲突步长结果被保存。实现后覆盖默认 30 秒、5 秒与 5 分钟边界、显式步长、负值、非整秒和超限值。真实采集器至归一化器验证七类指标保留有效步长，日志省略该参数。
- 临时移除 Worker 的步长冲突保护，`TestCollectionWorkerValidatesRuntimeWindowAndStep/mismatched_step` 因错误保存八份 Runtime Evidence 且没有缺口而失败。恢复保护后，相关包完整 race 检查通过。
- Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，包含一条评测案例、94 条 Python 测试和启动脚本验证。`make web-check` 通过，包含 57 条 Vitest、lint、类型检查与生产构建，保留既有 Vite 大分块提示。`go test -race ./internal/connector/runtime ./internal/evidence ./internal/worker -count=1` 通过。
- Kiri 复用现有 PostgreSQL 17 Alpine 镜像创建专用容器，随机回环端口且无共享挂载。配置 `RELYTHRA_TEST_DATABASE_URL` 执行 `go test ./internal/store ./internal/api ./internal/worker ./migrations -count=1` 通过。新集成用例验证旧零值、30 秒和 1 分钟查询的持久化与重放，得到 21 份不同指标记录和一份共享生命周期记录，时间线和详情保留正确参数及原始采集时间。容器已停止并自动删除，清理后容器查询为空。
- `git diff --check` 与 `gitleaks dir --redact --no-banner .` 通过。以 `edbad5f` 为基线按 code-review 复查规范与需求两轴，检查可选字段兼容、零值未知、合法范围、冲突拒绝、来源独立组和重放身份，自查未发现阻塞项，人工 Review 仍待完成。
- 本轮本地未执行完整 Compose smoke。远程 Backend、Frontend、Compose smoke 按最终 PR HEAD 单独报告，遵循用户要求只读取当时状态。该交付为 Issue #17 的前置切片，继续使用 `Refs #17`。

## 发布前后内存与启动时间采样完整性

基线为 #144 合并后的 `c556a29`。Issue #17 要求关键数据缺失时降级。原规则只检查内存样本是否都有启动时间对应值。两份指标同时漏采时仍会通过，例如按分钟查询却只有第 0、1、2、5、6、7 分钟的观测。#141 已保留实际查询步长，本次仅消费存量字段。

1. 在 `internal/diagnosis/memory_deployment_test.go` 和 `internal/api/memory_deployment_test.go` 明确完整的正向样本与查询步长。先用 Analyze 和真实归一化到诊断接口的测试复现缺步长、同时漏采等场景误判。检查发布时序与流量证明、候选支持引用、置信等级及输入顺序稳定性。
2. 在 `internal/diagnosis/memory_deployment.go` 按固定查询边界与合法步长核对每个应有时间点，要求同一窗口内存与启动时间完整对齐。复用 Runtime 预算，允许末尾不足一个步长。先检查快照唯一性，步长不参与作用域区分。将验证后的内存样本传给 `memory_traffic.go`，由 `rules.go` 只计算一次部署见证。更新规则集与 `proof.go` 策略版本，并在 README 记录历史证据重算影响。
3. 执行诊断与 API 回归、race、Go 全量检查、评测和演示脚本测试、前端检查、独立 PostgreSQL 集成、diff 和脱敏扫描。按最终提交分别报告远端 CI 与人工评审。

风险 high，旧数据缺步长时保留增长信号，发布时序和流量证明缺失，可能降级。无迁移、外部调用或部署变化，回滚为撤销本次提交。仍需健康对照、版本差异和其他故障类型的完整证明，继续 Refs #17。

### 本地验证记录

- 修复前已复现两份指标同时漏掉第 3、4 分钟仍满足两项证明。修复后，缺点、时间偏移、步长不合法、窗口不一致和冲突快照均不能提供这两项证明。完整网格允许末尾不足一步，反转证据顺序不改变结果。
- Go 1.26.5 下 `make fmt-check vet test build case-check demo-artifact-check dev-script-check`、诊断与 API 包测试及 race 检查通过。提交前复跑 `go test -count=1 ./internal/diagnosis ./internal/api -run 'Memory(Deployment|Traffic)'` 通过。
- Kiri 隔离 PostgreSQL 17 环境下 API、store、worker、migrations 集成测试通过，临时容器已清理。`make web-check` 通过，57 项 Vitest 通过，构建仍有既有分块大小提示。
- `git diff --check` 和 `gitleaks dir --redact --no-banner .` 通过。自查已核对 Runtime 查询点数上限、毫秒时间边界、快照唯一性和两项证明的证据引用。本地未运行完整 Compose smoke，远程检查与人工评审以 PR 记录为准。

## 发布前已持续增长的时序反证

基线为 #145 合并后的 `0e425b4`。Proposal 7.5 与 Issue #17 要求识别早于部署的增长。当前诊断把可核验的相反时序和观测缺失都标为 `missing`。本次只判断增长起点相对发布的顺序，保留内存增长信号，不推断泄漏或排除发布影响增长速率。

1. 在 `internal/diagnosis/memory_deployment_test.go` 和 `internal/api/memory_deployment_test.go` 先复现跨部署持续增长未生成反证。验证正反引用、独立来源数、流量检查、顺序稳定性及归一化后的 API 输出。
2. 在 `internal/diagnosis/memory_deployment.go` 复用唯一部署、同一容器连续性和完整采样校验。沿用两侧各至少三个样本的门槛。只有截至窗口末尾的严格递增序列从发布开始前至少三个点延续到发布结束后至少三个点，才认定为反证。边界时刻不计入两侧。中断、重启、歧义或缺采样保留未知。
3. 在 `internal/diagnosis/rules.go` 和 `proof.go` 传递 `contradicted` 并给出解释。内存曲线仍支持增长，部署与启动时间共同构成时序反证，不重复充当支持来源。流量检查仅沿用正向时序。更新规则和证明版本及 README。
4. 执行 Go 定向回归与 race、全量 Go 与脚本检查、前端检查、隔离 PostgreSQL 集成、diff 和脱敏扫描。提交普通 PR，核对 M3、标签和远端检查。

风险 high，历史重算可能新增反证引用。无新字段、迁移或外部调用，回滚为撤销本次提交。健康对照、版本差异及其他故障证明仍需后续交付，保留 Refs #17。

### 反证验证记录

- 原实现对持续跨发布增长和较早平稳后持续增长均返回 `missing`，API 反证列表为空。实现后两种场景返回 `contradicted`，反转证据顺序结果一致，采样缺口、边界点不足、重启、平台期、回落及部署歧义用例保持缺失。
- 自查发现仅凭通用证明状态生成具体时序解释会超出输入信息。通过 `TestEvaluateProofsDoesNotInferMemoryOnsetFromStatusAlone` 复现后，将解释限定在已核验实际样本的规则层。通用评估器保持既有分级与引用校验。
- 本机默认 Go 1.27 的 gofmt 对两份既有 Loki 测试有缩进差异，未修改无关文件。切换 Go 和 gofmt 至 1.26.5 后，`make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，含一条评测案例及 107 项脚本测试。诊断和 API 包定向回归及 race 检查均通过。
- `make web-check` 通过，含 57 项 Vitest，保留既有 Vite 分块大小提示。Kiri 隔离 PostgreSQL 17 使用临时内存文件系统，store、API、worker 和 migrations 集成测试通过，容器已自动清理。本地未跑完整 Compose smoke，远程 CI 与人工评审在 PR 单独核验。

## 容器内存趋势对照的时间与身份校验

以 #146 合并后的 `e69a226` 为基线。Issue #17 要求时间与范围一致，ADR 0005 限定显式映射的身份边界。现有对照只要求每个容器各有三个有序点，允许完全错开的样本进入同一份趋势比较。重复身份也可能被后写入的记录覆盖。

1. 在 `internal/diagnosis/memory_peer_test.go` 复现时间错位、共同漏采、重复身份与单向映射造成的错误对照。覆盖乱序、缺步长、边界、单个 peer 不可用与目标增长信号保留。将 `rules_test.go` 的正向样本补全到实际查询窗口。
2. 在 `internal/api/diagnosis_integration_test.go` 保留平稳、递增两轮快照，增加只漏采一个 peer 时间点的第三轮。补全 `runtime_diagnosis_mix_integration_test.go` 的内存查询网格，继续验证与宿主机压力、重启候选共存。
3. 在 `internal/diagnosis/memory_deployment.go` 提取已排序 Runtime 样本的完整网格检查，在 `rules.go` 的内存趋势对照复用。保留单容器增长信号与对照可用性两个独立判断，要求同一快照内目标和 peer 身份唯一、相互映射且两条曲线完整。缺口只影响相关对照，不推断健康或版本差异。更新规则集版本和 README，保持置信策略、API 结构与数据库不变。
4. 运行诊断定向与 race、Kiri 隔离 PostgreSQL 的 API 及持久化集成、Go 全量和脚本、前端、差异和凭据检查。核对最终 PR 的 M3、标签和远端检查。

风险 high，旧数据缺步长时对照降级为不可用。回滚为撤销本提交，无迁移和新增外部访问。完整健康对照、版本差异及其他故障类型验收仍待后续交付，保留 Refs #17。

### 对照验证记录

- 在基线复现错开采样、共同漏采仍判为可比较，以及同一容器重复记录换序导致结果变化。额外回归发现自引用与非容器标识可进入对照列表，规则层复用现有身份校验过滤两者。重复目标身份的快照不再任意选取曲线。通过 Go overlay 将最终新增单测对基线重放，确认能检出上述问题。
- Kiri 隔离 PostgreSQL 17 上，修复前第三轮持久化快照中少一个采样点的对照被归为未观察到递增趋势。修复后该轮标记不可用，前两轮保留原始证据引用及各自分类。store、API、worker 和 migrations 集成测试全部通过，临时容器已自动清理。
- Go 1.26.5 下新增回归连续运行 10 次通过，诊断和 API 包及 race 检查通过。`make fmt-check vet test build case-check demo-artifact-check dev-script-check` 通过，含 1 条评测案例和 107 项脚本测试。`make web-check` 通过，含 57 项 Vitest，构建保留既有分块大小提示。
- 复查采样边界、缺步长降级、反向链接和多容器隔离。每个对照独立校验内存样本，其他 Runtime 模板有缺口时保留不完整标记。此次没有验证容器健康，也未在本地执行完整 Compose smoke。远程 CI 与人工评审以 PR 记录为准。

## 四类诊断的最终验收

基于主干 `080e96c`，将采集版本、正式报告、复算核验和工作台导出放在同一批交付。持久化与升级边界见 [ADR 0014](../adr/0014-rule-reports.md)。[诊断置信等级回归](../../README.md#诊断置信等级回归)列出四组数据库测试的运行命令。测试使用独立 PostgreSQL 17 和受控来源，未连接生产监控。

| 验收问题 | 回归依据 |
| --- | --- |
| 四类证据完整时能否给出可追溯的高置信候选 | `TestPersistedSlowQueryControls`、`TestDiagnosisFromPersistedMemoryControl`、`TestPersistedConfigurationDependencyChecks`、`TestDiagnosisPersistedHostOOM` 分别保存高置信输入，核对正式报告、复算、机制、证据引用和独立来源。 |
| 数据缺失、部分采集、时间偏差、显著反证或冲突如何处理 | `TestEvaluateProofsConfidenceMatrix` 逐项检查缺失、反证和错误来源。`TestEvaluateProofsConfidenceLevels`、过期与冲突用例检查降级原因。不同评级表达定性判断，不表示概率。 |
| 派生指标和部署能否重复提供证明 | 矩阵对同组多个指标只计一个来源。`TestChangeProofRequiresDiffEvenWithinDeploymentFamily` 验证同次部署即使存在 GitHub 证据，对应证明项也必须实际引用它。只收紧不合法引用的校验，不改变合法分析的分级与阈值。 |
| 重新排序、补采或映射变化是否改写结论 | `TestAnalyzeConfidenceGolden` 对照固定预期并反转证据顺序，`TestReportRanksProofsWithoutPromotingSignals` 复查并列和截断，四组入库测试核对留存报告。旧清单缺失、版本不兼容和超限输入由 `TestDiagnosisReplayHistoricalAvailability` 覆盖。 |

领域评审重点为告警症状、触发变更和故障机制的界限，特别是无发布、同版本再次部署、健康实例对照和同时存在配置反证的情况。人工评审与远程 CI 以 PR 实际记录为准。
