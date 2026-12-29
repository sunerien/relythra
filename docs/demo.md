# Compose 业务与观测演示

首次演示请从[三类故障与交付证据](verification.md)开始。下文提供常驻演示环境、具体查询和单项复验步骤。

这是 Issue #6 的本地可信环境：orders → inventory → 独立 demo PostgreSQL；Prometheus 采集业务/Worker/node/cgroup 指标；Alloy 采集业务 JSON 日志到 Loki；Grafana 提供 Viewer 面板、目标不可用告警和签名 Webhook Contact Point。`make demo-smoke` 在隔离项目中通过管理 API 为 Inventory 配置固定 Prometheus service/database latency、Loki slow_queries 和 Docker Compose Runtime 模板，停止并恢复 inventory 触发 FIRING/RESOLVED 通知，再验证 HMAC 验签、同一 Investigation 的 Grafana Evidence，以及 Worker 自动持久化的 Prometheus latency、Loki 请求日志和 8 类 Runtime HOST Evidence，并回读 Evidence 深链。演示先等待 raw cgroup 内存历史覆盖至少两个 Worker 两分钟查询步长，再记录基线并注入有上限的内存增长；确认增长后再等待两个 Worker 查询步长，使 alert-relative 网格在告警前至少有一次注入后的求值；触发告警前还要求 Prometheus range query 已出现同一 raw cgroup 的注入前与后续增长样本，随后验证同一调查的 Runtime container memory Evidence 持久化了对应 opaque 身份的基线与至少 16 MiB 增长样本；该身份仍只表示 raw cgroup 资源，不推断服务归属。Loki 检查要求日志归属 Inventory/demo、保留不可信数据标记，并包含真实 `/stock` 请求及有限的非负 `duration_ms`，同时校验原始查询引用。Runtime 检查要求保留 HOST 归属、映射作用域、模板版本、部分采集标记和显式数据缺口，不将原始 cgroup 当作容器/服务身份。慢 SQL 发布与延迟告警关联后，还会验证同一 Investigation 的数据库查询指标、实际慢查询日志、Runtime 证据和带 Evidence 引用的固定规则候选。慢 SQL Investigation 还会由 Worker 按部署事件中的 Commit SHA 查询隔离的 GitHub API 兼容 fixture，并回读同一调查的 GitHub Evidence 深链。fixture 对同一 SHA 稳定返回 Commit、关联 PR、Diff 和 `go.mod`；断言校验部署 Commit 关联、文件清单、依赖内容、fixture 来源、调查/服务归属与不可信文本标记。该 smoke 只允许 Worker 访问 Compose 内部的 `github-fixture:8081`，不访问公网 GitHub、不配置 GitHub 凭据，也不接受任意仓库地址或查询文本。GitHub Connector 对真实 API 协议的行为由使用受控 HTTP server 的自动化测试验证。`make demo-smoke-repeat` 顺序执行三次完整演示：第一轮使用独立干净项目，第二轮初始化专用持久项目，第三轮使用同一 Compose 项目、同一组临时凭据和既有数据卷重新完成慢 SQL 告警与诊断流程。第三轮在更新数据源映射前，必须从 PostgreSQL 找到上一轮已完成的 Inventory Investigation，并确认 Deployment、GitHub、Prometheus、Loki、Runtime 五类 Evidence 均已持久化，且至少有 8 条 Runtime Evidence；缺少任一条件会在明确阶段失败。复跑期间子脚本只移除容器和网络，不删除卷或共享临时 Secret；外层脚本无论成功或失败，都会清理它创建的专用项目、卷和 Secret。首轮失败立即停止，失败运行仍保留脱敏诊断产物。

停止 Inventory 前，smoke 每 6 秒通过 `/orders` 产生真实请求，并查询固定 latency 模板。预热检查采用与 Worker 一致的五分钟回看窗口和两分钟步长，等待范围查询出现有限且大于 0 的样本后再触发故障，最多等待 180 秒。这样可以覆盖告警前的采样点。

## 启动

基础 API/Worker/Web 的无 Docker 入口仍是 `./scripts/dev.sh`。下面的完整演示需要 Docker Compose v2、约 4 GiB 可用内存与 Linux cgroup。Docker Desktop 指标代表其 Linux VM，不能代表 macOS/Windows 物理宿主机。

先按 README 创建 `secrets/postgres_password`、`secrets/management_token` 并复制 `.env.example` 为 `.env`，再创建五份独立随机演示凭据。重复启动不要重新生成已有凭据：数据库与 Grafana 初始化密码保存在卷内，覆盖文件不会自动修改已有账号。

```bash
mkdir -p secrets
chmod 700 secrets
for name in demo_owner_password demo_reader_password observability_token grafana_admin_password grafana_webhook_secret; do
  if [ ! -e "secrets/$name" ]; then
    (umask 077; openssl rand -hex 32 | tr -d '\n' > "secrets/$name")
  fi
done
./scripts/demo.sh up
./scripts/demo.sh status
```

签名 Webhook 使用独立的 `grafana_webhook_secret` 文件，分别挂载给 API 与 Grafana。API 使用 `file:/run/secrets/grafana_webhook_secret`，Grafana bootstrap 导出变量供 Contact Point provisioning 使用。`DEMO_GRAFANA_WEBHOOK_SECRET_FILE` 必须指向该文件。Grafana 的本地来源链接使用 `DEMO_GRAFANA_PORT` 对应的回环端口。

`observability_token` 以宿主机权限文件挂载给 API/Worker。入口脚本在容器内复制到仅 `relythra` 用户和组可读的 `/run/relythra-secrets/observability_token`，不修改宿主机文件权限。数据源映射若使用该只读 Token，SecretRef 应填写 `file:/run/relythra-secrets/observability_token`；不要引用 `/run/secrets/observability_token`，因为容器会以非 root 用户运行服务。

旧 `.env` 需从 `.env.example` 补充 `DEMO_*_FILE`。Secret 路径相对于 `deploy/compose/`；不要提交 `.env`、`secrets/` 或含 Token 的截图/命令历史。只读 Token 限制为至少 32 个字母、数字、下划线或连字符。

Inventory 的可控内存增长注入器默认关闭。仅在专用演示环境将 `DEMO_MEMORY_GROWTH_ENABLED=true` 后，Inventory 才注册 `POST /internal/test/memory-growth`；每次保留 4 MiB，最多 8 次（32 MiB），到达上限后返回 `409`。该接口只在内部 Compose 网络可达，不发布宿主机端口。该入口供后续 Runtime 采集演练使用，不会由诊断系统自动调用；演练结束需重建 Inventory 容器释放内存。

| 入口 | 默认地址 | 权限/用途 |
| --- | --- | --- |
| Relythra Web | http://127.0.0.1:3000 | 当前健康工作台 |
| API | http://127.0.0.1:8080/health/ready | 领域读取/管理需独立管理 Token |
| Worker | http://127.0.0.1:8081/metrics | 心跳指标 |
| orders | http://127.0.0.1:18090/orders | 真实请求 inventory 的库存只读请求 |
| Grafana | http://127.0.0.1:13001/d/relythra-demo | 默认匿名 Viewer |
| Prometheus 网关 | http://127.0.0.1:19090 | 独立只读 Bearer Token |
| Loki 网关 | http://127.0.0.1:13100 | 同一演示只读 Bearer Token |

所有发布端口仅绑定回环。inventory、演示数据库、Alloy、node_exporter、cAdvisor 和原始存储不发布端口。控制面 PostgreSQL 仍在 15432；演示数据库使用不同实例、网络、卷、账号和凭据。

Grafana 管理员用户名为 `admin`，密码来自 `secrets/grafana_admin_password`，仅用于人工管理。数据源和面板由文件配置且不可在 UI 修改。初始告警 `Demo target unavailable` 检查每个示例服务的抓取可用性；它不表示数据库 readiness。`Demo inventory request latency high` 根据最近 30 秒 Inventory `/stock` 请求的平均延迟，在持续超过 150 毫秒时触发；没有请求数据时不会触发。该规则与慢 SQL 故障演练的自动关联尚未验证。告警 Contact Point 将事件发送到 Relythra 的 Grafana Webhook，使用 Grafana 原生 HMAC-SHA256 与时间戳签名；签名密钥由本地准备步骤随机生成，并通过独立 Secret 文件提供。普通 `demo.sh` 环境需要先在控制面创建 `relythra-demo` Project 及同名 Service，才能匹配并创建 Investigation。查看/编辑告警需要管理员，Viewer 用于浏览面板。

## 产生与核验观测数据

```bash
curl --fail http://127.0.0.1:18090/orders
# 返回 available=42，来自独立 demo 数据库的固定种子。

curl --fail --get \
  --header "Authorization: Bearer $(cat secrets/observability_token)" \
  --data-urlencode 'query=demo_http_request_duration_seconds_count' \
  http://127.0.0.1:19090/api/v1/query

curl --fail --get \
  --header "Authorization: Bearer $(cat secrets/observability_token)" \
  --data-urlencode 'query={project="relythra-demo",env="demo"}' \
  --data-urlencode 'limit=20' \
  http://127.0.0.1:13100/loki/api/v1/query_range
```

业务日志包含 `project/service/env/host/container/runtime_type/release`，container 来自容器 hostname，host 是明确配置的 `demo-host`。它们是示例环境的显式身份，并非从 Docker 名称推测。采集器缺少 service/host/container 时丢弃该记录，计入 Alloy `loki_process_dropped_lines_total` 及对应 missing_* reason；可以通过 Prometheus 查询 Alloy 的采集器指标，或查看容器日志排查。

Prometheus 每 5 秒抓取两个示例服务、Worker、node_exporter、cAdvisor 和 Alloy，共 6 个 targets。业务请求指标只有固定路由和状态标签；`demo_service_info` 单独提供与日志一致的实例、版本与环境标签，探活/任意路径不会引入高基数。P95 需要多次业务请求与至少两个抓取点；没有数据不是健康零值。工作台 API 的真实业务指标尚未实现，当前只抓 Worker 心跳。

### 查看数据库连接池等待

inventory 在 `/metrics` 导出 `db_client_pool_waits_total`。它直接读取 Go `database/sql` 的 `DBStats.WaitCount`，统计进程内等待过连接的次数，包括等待后取消的请求。抓取不会查询数据库，不记录连接串或 SQL。orders 没有业务数据库连接池，因而不导出该指标。

部署新版 inventory、API 和 Worker 后，在 inventory 的 Prometheus 映射 `template_ids` 中加入 `prometheus.database.pool_waits.v1`，保留其他已授权模板。已有映射不会自动启用。回滚前先移除该模板。隔离演练自动配置该模板，Runtime 场景会核对停止 inventory 前的样本和证据深链。

在调查时间线选择 `PROMETHEUS` 并打开该模板的证据详情。`unit` 为 `waits`，同一实例的样本值是累计次数。模板只保留与 `demo_service_info` 标签一致、抓取时间距采样时刻不足 15 秒的计数。采样之间的变化只能定位到抓取间隔。计数缺失、回退或不完整时，诊断无法用它判断持续排队。详见[诊断规则](../README.md)。

### 查看 PostgreSQL 锁等待

inventory 从连接池获得连接后开始计时。库存读取或演示延迟查询执行满 150 毫秒时，服务用同一只读账号在独立连接上检查一次 [PostgreSQL 会话状态](https://www.postgresql.org/docs/17/monitoring-stats.html#MONITORING-PG-STAT-ACTIVITY-VIEW)。检查限定当前库、当前用户和正在执行这次调用的后端进程。仅在会话处于 `active` 且 `wait_event_type` 为 `Lock` 时，`db_client_lock_waits_observed_total` 增加一次。`pg_sleep` 延迟和连接池排队本身不会增加此计数。

观测池按需使用至多一个额外连接，业务池仍为四个连接。每次检查限时 250 毫秒，调用结束即取消，不等待探测结果。`/metrics` 只读取累计次数，不触发查询，不输出进程号、SQL 或账号。采样前已解除的锁、探测失败和超时都可能造成漏计。一次观测后即使业务调用最终失败也保留计数。

更新 inventory、API 和 Worker 后，在 inventory 的 Prometheus 映射 `template_ids` 中显式加入 `prometheus.database.lock_waits.v1`。映射仅控制 Worker 采集，inventory 自身随新版启动观测。隔离演练会授权该模板并在 Runtime 场景检查时间线和详情。回滚时先移除模板，再恢复服务版本。既有账号权限、业务表和数据卷无需变更。

### 查看 PostgreSQL I/O 等待

inventory 复用上面的会话检查。`wait_event_type` 为 `IO` 时，`db_client_io_waits_observed_total` 增加一次。一次采样最多计入一类等待。`Lock` 单独计数，`LWLock`、`Client`、`Timeout` 和空值均不计入这两类。检查的时机、次数、超时和只读账号保持不变。

更新 inventory、API 和 Worker 后，在 inventory 的 Prometheus 映射 `template_ids` 中显式加入 `prometheus.database.io_waits.v1`。旧映射不会自动授权。回滚前先移除该模板。隔离演练会在 Runtime 场景核对新指标的时间线和证据详情。

在调查时间线筛选 `PROMETHEUS`，打开该模板的证据详情。`unit` 为 `waits`，每条序列记录一个实例进程的累计观测次数。比如样本 `0 → 1 → 3` 表示两个间隔都有新增观测。采样会漏掉短暂等待。计数持平不能排除 I/O 压力，空的等待类型也不能证明 CPU 饱和。

### 查看数据库容器压力

在支持 cgroup v2 和 [Linux PSI](https://docs.kernel.org/accounting/psi.html) 的环境中，`demo-postgres` 每次健康检查通过后读取自身 `cpu.pressure` 和 `io.pressure` 的 `some avg10`。它们反映最近约 10 秒内至少一个任务因相应资源而停顿的时间占比。其他会话和探针也会影响读数，无法由此定位被阻塞的 SQL 或确定磁盘已饱和。

1. 用新版演示 Compose 重建 `demo-postgres` 和 inventory，同时更新 Worker、API。数据库仍使用原数据卷。inventory 只读挂载单独的指标卷，`/metrics` 导出 `demo_database_cpu_pressure_percent`、`demo_database_io_pressure_percent` 和 `demo_database_pressure_timestamp_seconds`。仅适用于本演示的一对一连接关系，详见 [ADR 0012](adr/0012-demo-database-pressure.md)。
2. 在 inventory 的 Prometheus 映射 `template_ids` 中按需加入 `prometheus.database.cpu_pressure.v1`、`prometheus.database.io_pressure.v1`。已有映射不会自动授权，固定查询只接受与 `demo_service_info` 标签一致且测量时间距查询采样点不足 15 秒的非未来样本。
3. 在调查时间线筛选 `PROMETHEUS`，核对模板、实例、发布版本和 `percent` 样本。诊断要求完整且唯一的同窗口快照，步长与两条延迟曲线一致且至少 15 秒。CPU 和 I/O 分别判断，某项冲突只撤回该项。连续三个读数均达到 10% 时才可作为同步延迟上升的反证，不能推断采样间隙的状态。

缺少任一 PSI 文件、没有私有 cgroup v2 视图、记录异常或超时都会使这对指标缺失。不要把缺失值填成零。Runtime 演练会独立检查内核支持情况，支持时核对两项证据的时间线和详情。回滚前先从映射移除两个模板，再恢复旧版服务和演示配置，保留数据卷。

### 核对应用时间与抓取时间

orders 和 inventory 在处理每次 `/metrics` 请求时生成 `demo_service_time_seconds`，精度为毫秒。该指标使用应用的 Unix 时间，沿用 `demo_service_info` 的实例标签，不触发依赖探测。演示服务不自行设置 Prometheus 样本时间，因此可以用应用读数减去同一原始样本的抓取时间。

```promql
(demo_service_time_seconds{job="demo"} - timestamp(demo_service_time_seconds{job="demo"}))
  and (demo_service_time_seconds > 0)
  and (demo_service_info == 1)
  and (timestamp(demo_service_time_seconds) == timestamp(demo_service_info))
  and ((time() - timestamp(demo_service_time_seconds)) >= 0)
  and ((time() - timestamp(demo_service_time_seconds)) < 15)
```

例如 10:00:12 抓取，应用报告 10:00:13，10:00:20 求值时仍返回 +1 秒。差值包含请求传输和服务处理延迟，不能精确测量时钟偏移，也无法判定哪个时钟有误。使用自带样本时间戳的其他导出器时，原始样本时间未必代表 Prometheus 的抓取时间。

1. 更新演示服务、API 和 Worker。在目标服务的 Prometheus 映射保留原有模板，按需添加 `prometheus.service.clock_difference.v1`。更新时带当前 `expected_version`。既有映射不会自动启用。
2. 在调查时间线查看该模板的 `seconds` 序列。固定查询还限定用途对应的服务、环境和 `runtime_type="docker-compose"`，要求完整标签匹配、两项指标同批抓取，且抓取距求值不足 15 秒。缺失不补零。
3. 要让宿主机诊断使用此证据，还需[显式绑定就绪实例](#为容器内存证据绑定就绪实例)并命中 OOM 估算。`make demo-smoke` 的隔离 inventory 映射会核对时差样本的时间线和证据详情，不注入时钟故障。
4. 回滚前先从已启用的映射移除此模板，再恢复上一版 Worker、API 和演示服务。无需改动数据库或删除已入库证据。

### 核对应用堆样本

orders 和 inventory 在未取消的 `/health/ready` 探测完成时读取 Go 运行时的 `/memory/classes/heap/objects:bytes`，每个服务进程每分钟最多记录一次。探测失败仍可采样，停止探测会留下空档。该值表示堆对象占用的字节数，含尚未回收的对象，与 cgroup 工作集的统计口径不同。

1. 更新演示服务、Worker 和 API。在服务的 Loki 映射中保留已有模板，带当前 `expected_version` 添加 `loki.service.heap_samples.v1`。既有映射不会自动启用。可在 Grafana Explore 用下面的 LogQL 核对 inventory 的原始记录。
2. 在调查时间线确认 `heap sample` 日志包含正整数 `heap_objects_bytes`，正文时间与 Loki 时间一致。启用[显式实例绑定](#为容器内存证据绑定就绪实例)后，诊断核对宿主机、应用容器、发布及作用域。采样器初始化时间 `observer_started_at` 必须一致，且在容器启动至压力首点之间，含两端。
3. 例如压力采样在 10:00、10:02 和 10:04，堆样本须覆盖 [10:00, 10:01)、[10:01, 10:03) 和 [10:03, 10:04]。全部目标样本都参与判断。中途回落、重复时间、换版、截断或有下一页均不采信。未命中时仍保留原有压力和 OOM 估算。
4. 回滚前先从映射移除新模板，再恢复上一版 Worker、API 和演示服务。无需迁移数据库或清理历史证据。

```logql
{service="inventory",env="demo"} |= "heap sample"
```

`make demo-smoke` 在隔离的 inventory 映射中检查堆样本的时间线和证据详情。默认演示环境没有显式 cgroup 身份绑定，不能据此确认堆增长与 OOM 的关联。

### 核对跨系统采样时间

在调查的宿主机候选中查看 `proof.assessments` 的 `clock_skew_checked`。使用前面两节的时差、堆日志以及[已绑定的就绪实例](#为容器内存证据绑定就绪实例)。本次判定只读取已入库证据，无需增加查询或修改系统时间。

1. 从压力首点到 OOM 估算终点，核对该宿主机上全部映射实例的应用时差。目标与同组实例都要有同一网格的完整数据，发布和容器身份须一致。其他主机的读数不参与统计。
2. 把零和所有实测差值一起取最小值、最大值。两者跨度须严格小于宿主机抓取时效上限 15 秒。例如实测 −0.5 到 +0.25 秒，分别将每条应用记录向前推 0.25 秒、向后推 0.5 秒，检查可能落入的时间范围。接口只展示实测极值。
3. 堆采样器启动时间仍须在容器启动与压力首点之间。返回页内目标样本不能进出压力窗口或跨段，窗内相邻样本的时间范围不能重叠或相接。例如分界为 10:01:00 时，10:01:00.100 的记录向前推 0.25 秒就会跨段。
4. 如有完整请求日志页，逐条检查已映射的 HTTP 5xx。OOM 估算窗口左开右闭，窗外同组失败也可能移入窗口。若可能跨界，或原窗口已有其他实例的失败，不能确认时间对照通过。

这项检查只覆盖保留的样本。差值含抓取延迟，不能作为时钟偏移校准值。默认 Compose 缺少显式 cgroup 绑定，正向关联由带绑定的数据库集成测试覆盖。只回退本次诊断规则时恢复上一版 API 即可，现有模板与历史证据可以保留。

### 查看依赖就绪状态

Compose 每 5 秒请求一次 `/health/ready`。inventory 检查数据库和库存数据，orders 检查 inventory 的就绪接口。两个服务都把最近完成的探测结果写入 `demo_service_ready`（成功为 1，失败为 0），并用 `demo_service_readiness_timestamp_seconds` 记录探测完成时的 Unix 秒数。两个指标沿用 `demo_service_info` 的全部实例和发布标签。抓取 `/metrics` 不发起探测，业务请求和存活检查也不刷新时间。

首次探测前或距上次探测已满 15 秒时，服务省略这两个样本。调用方断开导致的取消不更新结果。下面的查询按全部标签匹配，过滤掉缺少实例信息、过期或时间在未来的探测。没有结果时状态未知。

```promql
demo_service_ready{job="demo"} and (demo_service_info == 1)
  and ((time() - demo_service_readiness_timestamp_seconds) >= 0)
  and ((time() - demo_service_readiness_timestamp_seconds) < 15)
  and (timestamp(demo_service_ready) > time() - 15)
  and (timestamp(demo_service_ready) <= time())
  and (timestamp(demo_service_ready) == timestamp(demo_service_readiness_timestamp_seconds))
  and (timestamp(demo_service_ready) == timestamp(demo_service_info))
  and (demo_service_readiness_timestamp_seconds <= timestamp(demo_service_ready))
```

`make demo-smoke` 在库存表缺失和演示数据库停机时分别等待两个服务上报 0，恢复后等待两者上报 1。就绪仅代表探测时依赖可用。`release` 来自演示配置，`container` 来自 hostname。两者不能证明镜像版本或 cgroup 归属，单靠就绪采样无法认定健康对照。

#### 在调查中核对就绪证据

`make demo-smoke` 在隔离的 inventory Prometheus 映射中授权 `prometheus.service.readiness.v1`。Runtime 场景在停止 inventory 触发告警后，通过时间线和证据详情核对停止前的探测样本。服务停止后可能无法抓取指标，这种缺口不能填成 0。

手工启用时，在对应项目、服务、环境的 Prometheus 映射中保留原有模板并追加此 ID。更新映射要带当前 `expected_version`。只配置 Runtime 映射不会启用这个查询。Worker 按 2 分钟步长查询，每次最多保留 2 条序列。每个点只描述求值时刻前 15 秒内的最近一次探测，无法证明两个采样点之间的状态。

固定查询限定 `job="demo"`、`runtime_type="docker-compose"` 和请求中的服务、环境。就绪值、值为 1 的实例信息和有效期内的探测时间必须匹配全部标签。证据只保留 `project`、`service`、`env`、`host_id`、`container`、`release`、`runtime_type`。主机或导出标签冲突、非法值、重复或偏离步长的时间点会使该序列被丢弃。缺点、超限或多个抓取目标报告同一实例和发布时标记采集不完整，不合并实例或填补空值。没有有效样本时记录缺失。

Prometheus 回看时可能从不同抓取中选出各指标的最新值。比如 10:00:20 求值时，就绪值仍来自 10:00:04，而探测时间已在 10:00:19 更新，这两条记录不能组合。查询要求三项指标的原始样本时间一致，且满足 `求值时间 − 15 秒 < 探测完成时间 ≤ 抓取时间 ≤ 求值时间`。若探测时钟超前，后续求值也不能让该次异常抓取变为有效。

新 Worker 仅给完整的就绪区间结果写入 `query_parameters.readiness_scrape_max_age_seconds=15`。瞬时查询、空结果、过期或部分结果不带该标记。此处使用演示服务由 Prometheus 赋予的样本时间，不能据此证明跨系统时钟同步。

#### 为容器内存证据绑定就绪实例

管理员确认某个 cgroup 与应用实例的归属后，可在 Docker Compose Runtime 映射的 `public_settings.container_mappings` 中为该项添加 `readiness_binding`。下面是单个映射项的示例，请按实际采集值填写。无法核实归属时省略整个绑定。

```json
{
  "host_id": "demo-host",
  "cgroup_id": "/system.slice/docker-example.scope",
  "readiness_binding": {
    "container": "checkout-1",
    "release": "v1"
  }
}
```

- `container` 和 `release` 填写就绪指标中对应的公开标签。两者都必填，区分大小写，长度为 1 至 128 个字符，以英文字母或数字开头，其余字符允许英文字母、数字和 `_.:-`。这两个值会进入调查时间线，请勿填写凭据。
- 在同一版映射内，一个主机上的同名实例只能绑定一个 cgroup，即使发布标签不同也不能重复。实例替换或发布后，核实归属并更新映射。历史证据保留原来的绑定和 `mapping_version`。
- 在调查时间线筛选 `RUNTIME`，打开 `prometheus.runtime.container.memory.v1`，查看 `measurements[].readiness_binding`。只有主机和 cgroup 精确匹配且有内存样本的测量才带绑定。未映射的 cgroup 和缺失样本的占位记录不带绑定。
- 绑定只记录预期标签。采集探测值仍需单独授权 Prometheus 就绪模板。移除绑定后，新采集的内存证据恢复原有格式。

若调查出现容器内存增长候选，在 `GET /api/v1/investigations/{id}/diagnosis` 返回的 `peer_memory_comparison.snapshots[].peer_runtime` 中查看对照实例的 `ready_at_all_samples`。规则按调查登记的项目、服务和环境核对主机、运行时、实例和发布标签。窗口和采样步长必须与内存证据完全一致。就绪快照必须唯一、完整且无警告。

全部采样点就绪时返回 `true`，至少一次未就绪时返回 `false`。两种情况都可用 `readiness_evidence_id` 回查 Prometheus 样本。同一主机的同名实例出现多个发布、样本缺失或 Runtime 窗口被裁短而无法对齐时，返回 `null` 并省略引用。仅凭就绪采样无法满足健康对照。诊断还会核对跨版本实例与同一宿主机的 CPU、可用内存和负载，详见 [诊断规则](../README.md)。当前 Runtime 采集仍有抓取时效和实例健康缺口，内存增长候选的置信等级最高为 `LOW`。

同一条 `peer_runtime` 记录的 `sampled_control` 可以解释为什么某个实例被排除。例如内存平稳，但一次探测未就绪且 OOM 窗口出现正估算，`status` 为 `excluded`，`exclusions` 同时包含 `not_ready` 和 `positive_oom_window`。若还缺启动时间，`missing` 也会列出 `start_time`。用对应的证据 ID 回查各条曲线。`candidate` 仅表示通过本窗口的采样筛选。`same_release_label` 比较双方探测中与绑定一致的发布标签，不能证明实际运行的镜像相同。

### 宿主机与容器观测

node_exporter 只读挂载 `/proc` 与 `/sys`，采集 CPU、内存、负载与时间；不挂整个宿主机根目录，宿主机磁盘容量当前不可用，不能输出磁盘根因证据。cAdvisor 仅挂只读 `/sys`，在无 Socket/无 privileged 条件下提供原始 cgroup 内存/CPU；连接器额外尝试查询 OOM 计数和启动时间，但这些指标在当前环境中可能缺失；Prometheus 用 `host_id` 标识逻辑宿主机，并加入 `mapping_status=raw_cgroup_only`。Runtime Connector 会按逻辑主机和原始 cgroup 的摘要区分资源实体，无法可靠映射时保留缺口，不会返回明文 cgroup 路径或推断 Compose 服务名。Loki 中匹配 restart/OOM 关键词的应用日志只作为未验证日志证据，不代表 Docker 生命周期事件；缺少日志或指标不会解释为零或健康。Docker Desktop 的 node_exporter 观测对象是 Linux VM，不是 macOS 宿主机。系统不支持 Kubernetes Pod/Node/Eviction。Runtime Connector 已接入采集 Worker：只有当 Runtime 映射包含 `runtime.containers.v1`、`runtime.host.v1`、`runtime.events.v1`，并且存在同作用域 Prometheus/Loki 映射时，Worker 才查询并持久化 8 类 Runtime Evidence；缺少任一依赖会写入结构化缺口。`make demo-smoke` 现在验证同一 Investigation 中的 8 类 Runtime HOST Evidence、来源链接和 Evidence 深链。演示映射不提供显式 cgroup 到服务的 `container_mappings`，因此不能据此声称已验证容器到服务的完整映射、健康 peer 或 Docker 生命周期事件；这些限制必须以 Evidence 的 PARTIAL/MISSING 状态和缺口展示。Agent 和工作台仍不消费 Runtime 连接器。Runtime Connector 独立请求默认每模板最多 10 条序列、240 个点；Worker 根据查询时间窗动态选择最多 100 条序列和所需点数，七个模板合计始终不超过 20,000 点；显式映射的 peer 组另限 16 个实体，以约束全连接 peer 元数据并保护单条 Evidence 的 64 KiB 上限。超出 peer 组上限时保留排序靠前的有效映射与闭合 peer 关系，并写入部分采集缺口；raw cgroup 查询最多使用 100 条序列预算。规范化时按实际 JSON 大小核算 64 KiB 上限，先压缩样本与 OOM 窗口；压缩到下限后仍超限时，按规范排序省略末尾 raw cgroup 测量及其派生 OOM 窗口，并记录 `omitted_raw_cgroups` 数量、`runtime_raw_cgroups_truncated`、`runtime_evidence_payload_truncated` 和 `PARTIAL`。保留的测量继续携带完整来源链接与首末样本。演示在注入前与触发告警前统计 cAdvisor 内存序列，同时检查 100 条查询上限和共享夹具规定的 68 个 raw cgroup 序列化安全容量。Go 回归将模拟指标送入 Runtime 采集器生成实体和实例 ID，再用真实 Evidence 规范化器验证 400 字节来源引用、纳秒时间和极值样本。在 64 KiB 内允许压缩中间采样点，但必须保留每个候选的身份、完整来源链接和首末样本；超限时提前明确失败。该演示容量只适用于固定演示来源和元数据。宿主机筛选在上游截断之后进行，可能遗漏目标主机，不能据此判定其没有运行实例；数据源必须由调用方预先授权，本库不提供项目隔离。存在服务映射、健康 peer 和生命周期事件缺口时，整批 Runtime 仍标为部分采集。默认演示的容器指标保留 `exporter_scrape_freshness_unavailable`。未来时间戳的启动证据会保留原始样本并标记 clock skew，不生成实例身份。

要核对宿主机时效，可从时间线打开 CPU、可用内存和一分钟负载三条 Evidence，查看 `query_parameters.host_scrape_max_age_seconds` 和原始查询。演示环境每 5 秒抓取一次。固定查询对每个求值点检查原始序列的 [`timestamp()`](https://prometheus.io/docs/prometheus/latest/querying/functions/#timestamp)，仅接受距求值时刻不足 15 秒且不晚于该时刻的样本。内存和负载各要求唯一序列。CPU 使用 5 分钟速率，要求参与计算的计数器集合与当前非空闲计数器集合一致，且每条计数器在窗口最初 15 秒内已有样本。刚启动时 CPU 可能缺点，缺点不会补零。

三条曲线须来自同一映射下唯一的采集实例，逐点覆盖同一查询网格，有来源链接，且无告警、裁剪、时钟偏差或未知缺口。只有全部通过，三条宿主机证据才独立标为 `COMPLETE` 并记录 15 秒上限。`Delay`、`Stale` 和 `LastObservedAt` 仍描述求值时间覆盖。该检查无法证明采样点之间持续健康，也无法核实 exporter 内部缓存。

若当前主机配置了 `container_mappings`，可在内存、OOM 和启动时间三条 Evidence 上核对 `query_parameters.container_scrape_max_age_seconds=15`。固定查询要求每个求值点的原始样本年龄在 `[0, 15)` 秒内，同一主机和 cgroup 只有一条源序列。OOM 使用 5 分钟 `increase` 估算，要求同一计数器在窗口最初 15 秒和末尾都有样本，整个窗口没有其他计数器与它冲突。估算值不能用来确定实际 OOM 发生时间或次数。

只有返回的容器全部显式映射、所有映射均有数据，且三条曲线来自同一采集实例、网格完整、启动时间稳定且不晚于最早 OOM 窗口起点，才可能一同标为 `COMPLETE`。跨采集实例会记录 `container_exporter_mismatch`。缺点、裁剪、响应告警或任一摘要需要压缩时，三条证据均不写时效上限。容器 CPU、生命周期日志和整批采集仍保留各自缺口，不能据此判定同组实例健康或确认故障根因。

`make demo-smoke` 在隔离项目中显式开启 Inventory 的有界内存注入器，记录注入前的 Prometheus raw cgroup 样本，触发 8 次 4 MiB 分配并确认第 9 次请求被拒绝，再等待同一 raw cgroup 的 working-set 样本至少增长 16 MiB。该断言只证明观测端看到了某个 cgroup 的内存增长，不把 cgroup 识别为 Inventory 容器或服务，也不验证 peer 健康、重启/OOM 或容器替换。退出时 smoke 会清理其专用 Compose 项目。

环境若无法提供非根 cgroup 指标，smoke 会失败，需检查 cgroup 权限、rootless 限制和 Docker Desktop 设置，不能用根 cgroup冒充业务容器。

诊断进程只加入 control/diagnosis 网络，Loki 原始写入只在 observation-backend；读网关允许明确 GET 路径，以及 Loki `/loki/api/v1/query_range` 的 POST 表单查询，POST 请求体上限为 16 KiB。其余方法与路径按白名单拒绝，写入路径返回 403。只读 Token 与控制面管理 Token 分开；部署发送 Token 与通知通道只在 `.env.example` 留独立 SecretRef 占位，当前不消费。

### 双副本重启与替换验收

在仓库根目录设置 `RELYTHRA_TEST_DATABASE_URL` 指向专用 PostgreSQL 17 测试库。测试账号需要创建和删除临时 schema 的权限。使用支持私有 cgroup v2 和 `up --wait` 的 Docker Compose，在本机执行以下命令。

```bash
make runtime-smoke
```

脚本创建随机 Compose 项目，启动两个相同的非 root 副本。每个副本限制为 0.5 CPU、96 MiB 内存、16 个进程，禁用网络、移除所有 capability，根文件系统和探测脚本均只读。副本只在自己的 loopback 提供就绪探测，无宿主机端口、Docker Socket、数据库连接或控制面凭据。首次运行需要拉取按多架构摘要固定的 Python 镜像。

1. 两个副本就绪后，各读取一次工作集、启动时刻和主机可用内存。工作集取私有 cgroup 的 `memory.current` 减去 `inactive_file`。
2. 编排器只向目标副本发送两次 `SIGUSR1`，每次最多分配 12 MiB，总上限 24 MiB。每一步都探测两个副本，要求目标工作集每次至少增长 6 MiB。对照副本必须持续通过各次探测、启动时间不变，工作集相对基线波动不超过 6 MiB。两者都不得出现 OOM kill。
3. 重启目标，核对进程收到 SIGTERM 的日志时间、再次启动时间和内存回落。再强制重建目标，要求容器 ID 变化，对照副本保持原身份。日志时间只是进程记录的退出信号时间。
4. 测试将采集值和日志交给受控的 Prometheus、Loki 测试适配器，以副本短 ID 作为本夹具的显式映射键。第一轮刻意只保留重启后的启动时间样本，用完整内存曲线检查跨实例误关联。生产 Runtime 连接器输出经 PostgreSQL 持久化后，测试分别按旧、新容器 ID 从同一调查的时间线读回窗口和来源。测试退出时清理项目、临时样本和本轮数据库 schema。

`make runtime-smoke` 验证真实进程与样本经过连接器、入库及 API 后的行为。适配器使用测试来源地址，不连接线上 Prometheus 或 Loki。实际采集链和网关由 `make demo-smoke` 覆盖。短时探测无法证明五分钟 OOM 窗口完整或实例始终健康，完整采样网格的对照判定由 `TestDiagnosisFromPersistedMemoryControl` 等测试覆盖。CI 在 Backend 任务中使用独立测试库运行双副本验收。

## 发布、故障与恢复边界

两个程序分别使用 `cmd/demo-orders` 和 `cmd/demo-inventory` 构建，可单独构建/替换镜像并修改 `DEMO_ORDERS_RELEASE` / `DEMO_INVENTORY_RELEASE` 标签。标签不等于已接入 DeploymentEvent，不能作为真实发布事实。更新单个服务示例：

```bash
docker compose -p relythra-demo -f deploy/compose/compose.yaml -f deploy/compose/demo.yaml up -d --build --no-deps inventory
```

inventory 从 `internal/demo/queries/` 编译嵌入两条固定查询。耗时达到 150 毫秒时，`slow query observed` 事件中的 `query_sha256` 标识实际执行的查询文件和内容。日志不包含 SQL 原文和文件路径。库存读取与固定延迟查询分别计算摘要，启用演示开关本身不会产生部署变更证明。

所有故障测试默认关闭。`DEMO_ENABLE_FAULTS=true` 仅对显式重建的 inventory 容器生效：inventory 的真实 `/stock` 调用先执行固定 `SELECT pg_sleep(0.2)`，然后读取种子库存，业务请求总预算为 2 秒；同一开关也启用容器内 `GET /internal/test/slow-query`，该独立测试请求预算为 1 秒。无任意 SQL/命令输入，无公开管理端口。`make demo-smoke` 在自己的隔离 Compose 项目里用 `baseline → slow-sql-fault → baseline` 重建 inventory，经 orders 业务入口发送请求，再核对 orders Prometheus 延迟直方图和 inventory Loki `duration_ms` 日志，最后验证指标/日志回到基线。延迟规则要求持续超过阈值 2 分钟，以覆盖 Worker 的两分钟采样网格；脚本最多等待 5 分钟，期间继续发送请求并等待该延迟规则的 FIRING 通知，按告警名称和接收时间查找对应 Investigation，恢复基线后检查同一 Investigation 的 RESOLVED 通知和 Grafana Evidence。慢 SQL 告警关联的 Investigation 还必须通过 Worker 自动采集数据库指标、慢查询日志和 Runtime，并由已有规则生成可回读证据的候选。代码变更关联由内部 GitHub API 兼容 fixture 验证，真实 GitHub 协议由 Connector 的受控 HTTP 测试验证。实际数据库调用（包括健康检查、失败调用和受限测试入口）按固定 `SELECT` operation 记录 `db_client_query_duration_seconds` 直方图；单次调用耗时达到 150ms 时记录 `slow query observed`、实际耗时和成功状态。指标与日志都来自数据库调用，日志不包含 SQL 文本、远端错误正文或故障开关。测试编排状态不能写入观测日志当作根因答案。

数据库断开：inventory/orders 的 `/health/ready` 返回 503，业务请求 503，`/health/live` 保持 200；控制面数据库独立，Relythra readiness 不受演示数据库影响。恢复 demo 数据库后自动重连，不自动执行重启、扩容、回滚。

首次空卷创建 `demo_stock` schema 版本 1 与 SKU 种子。旧卷缺表、缺 SKU 或版本不匹配会 readiness 503；检查 inventory 日志/数据库，再人工迁移。不要通过自动删卷掩盖版本问题。基础 goose 迁移仍只修改控制库。

## 持久化与资源

| 卷 | 内容 | 保留/限制 |
| --- | --- | --- |
| postgres-data | 控制面领域/审计数据 | down 保留 |
| demo-postgres-data | demo_stock 与只读业务角色 | down 保留，与控制面隔离 |
| demo-db-pressure | 演示库最新的 CPU 和 I/O 压力记录 | down 保留，满 15 秒失效 |
| orders-logs / inventory-logs | 当前与上一份 JSON 日志 | 各文件 4 MiB，总计各 8 MiB |
| prometheus-data | TSDB | 24 小时 / 256 MB 保留策略 |
| loki-data | 日志、索引、压缩状态 | 24 小时，非磁盘硬配额 |
| alloy-data | 采集游标 | down 保留 |
| grafana-data | SQLite、用户与告警状态 | down 保留 |

每个服务有 CPU、内存、PID 限制；stdout 日志 2×5 MiB。内存限额不是磁盘配额，需确保 Docker 数据盘容量。所有宿主机 bind 挂载只读，业务日志/数据库/观测数据是各自的命名卷。没有 privileged、Docker Socket、宿主机可写挂载或容器写 API。

```bash
./scripts/demo.sh down
```

此命令停止完整演示并保留卷。重置需要先备份并人工确认项目名和卷列表，之后只删除选定的演示卷；不要删除控制库 `postgres-data`。不提供一键清空用户数据的脚本。

## 自动验收与排错

```bash
make demo-smoke
```

需要 Python 3 和 Git；Go 构建输入（`cmd/`、`internal/`、`migrations/`、`go.mod`、`go.sum`、`deploy/docker/`）必须已经提交，以便记录本轮构建使用的 Commit。脚本创建独立随机项目、随机 Secret、专用端口 28080/28081/23000/25432/28090/29090/23100/23001。验收结束只删除该项目的容器、网络、卷和临时 Secret。不要把这个脚本改成连接共享/生产数据库。

smoke 失败时，脚本会在系统临时目录（`$TMPDIR`，未设置时为 `/tmp`）下的 `relythra-demo-smoke-artifacts/` 创建一个权限为 `0700` 的运行目录，记录失败阶段与退出码，保存 Compose 服务状态、最近 100 行服务日志、Prometheus 的 `up`/订单延迟/服务身份查询、最近 15 分钟的 Loki 业务和 inventory 日志响应，以及运行中 Grafana 的健康响应。如果已获得 Investigation ID，还会保存该 ID，并在 API 运行时保存详情和时间线 API 响应（最多 100 条）。单文件最多 1 MiB，未运行或无法访问的数据源会留下对应的 `.error.txt`。文件权限为 `0600`，文本产物落盘前会移除本次随机 Secret 和常见 Authorization、token、password 字段。渲染后的 Compose 配置、环境变量与 Secret 文件不会进入诊断包；临时 Secret 仍会在退出时清理。

可通过环境变量 `RELYTHRA_DEMO_ARTIFACT_DIR` 指定诊断包的父目录。成功运行不会创建诊断包。CI 中演示验收失败会上传诊断包并保留 3 天。失败诊断包可能包含演示日志和遥测数据，脱敏仅覆盖已知凭据和常见字段，应按诊断材料保管，分享前检查内容，不要提交到公开仓库或附加未脱敏的业务数据。

检查项包括真实 Grafana 告警经 HMAC Webhook 写入控制面、真实业务请求、慢 SQL 故障与恢复期间的 Prometheus/Loki 信号、6 个 targets、业务/宿主机/非根 cgroup/Worker 样本、两种服务日志与标签、Viewer 面板、只读拒写、数据库权限、演示数据库中断/恢复、重启保留数据。Webhook 检查覆盖 FIRING/RESOLVED delivery、同一 Investigation 的 Grafana Evidence 与公开读取链接。同一调查还必须包含 Worker 自动采集的 Prometheus latency、Loki 业务日志和 8 类 Runtime HOST Evidence；每条 Runtime Evidence 都检查固定模板、HOST 归属、PARTIAL/MISSING 状态、数据缺口、原始引用以及 Evidence 深链。Runtime 的 PARTIAL/MISSING 结果是该受限演示环境的预期：smoke 不会伪造服务级 cgroup 映射或 Docker 生命周期事实。慢 SQL 容器发布健康后，脚本初始化 Release 配置，再通过带管理 Token 的固定 API 登记 `SUCCEEDED` DeploymentEvent，使用实际发布开始/完成时间和构建源 Commit。Grafana 延迟告警必须自动将该事件纳入同一 Investigation；验收核对部署 Evidence 的事件 ID、服务归属、Release、Commit、版本、状态、起止时间及 Evidence 深链。当前慢 SQL 版本由同一构建通过环境配置启用；本地构建缺少 registry manifest digest 和外部部署记录链接，部署证据必须保留 `UNVERIFIED`/`PARTIAL`。Release 是目录配置夹具，部署事件、候选关联和 Evidence 均经系统正常入口生成。同一慢 SQL Investigation 还必须包含固定 `prometheus.database.query_latency.v1` 的 `SELECT` 延迟样本与 `loki.service.slow_queries.v1` 的真实慢查询日志，并验证它们位于发布后的重叠观测窗。`/diagnosis` 必须返回该服务的 `slow-query-latency-correlation.v1` 候选，引用这两条 Evidence；脚本回读每条引用核对归属、内容与原始查询链接。来源有部分采集时要求 `LOW` 并保留完整度缺口，两条来源都完整时要求 `MEDIUM`。这项验证证明数据库性能候选及其证据关联，以及模拟 GitHub 来源中与部署 Commit 绑定的 Commit、关联 PR、Diff 和依赖文件 Evidence；它不证明代码变更与故障之间存在因果关系，也不代表公网 GitHub 当前可用。`make demo-smoke-repeat` 覆盖三次完整运行及已有卷上的 Investigation/Evidence 持久性验收。已有卷检查要求同一 Inventory Investigation 的采集任务为 `COMPLETED`、关联告警为 `RESOLVED`，并保留 Deployment、GitHub、Prometheus、Loki、Runtime 五类证据及至少八条 Runtime Evidence。每轮还会单独等待本轮 Investigation 进入 `COMPLETED` 或 `INSUFFICIENT_EVIDENCE`，超时 180 秒即失败。复跑时容器重建会与保留的 cgroup 历史样本短暂重叠，内存基线在原有 420 秒期限内共同等待序列容量及查询历史就绪；仍超出 68 条序列容量时会失败，并保留超限原因。任何组件没就绪都会失败并报告具体服务/缺失样本。首次下载镜像超时可在网络恢复后重新执行；不把重跑当作解决 flaky。

`demo.sh up` 失败后不会清空数据；用 `status` 定位不健康组件，再用相同项目名和两个 compose 文件执行 `logs <service>`。不要输出 Secret、网关渲染文件或完整环境变量。Grafana 初始密码仅在空卷生效，修改 Secret 文件后应通过受控账号管理更新已有密码。


## 慢 SQL 端到端验收

在可只读挂载 Linux `/proc` 和 `/sys` 的 Docker 环境中，安装 Node.js 24 和 Google Chrome，确认演示端口空闲后从仓库根目录运行。

```bash
make slow-sql-e2e
```

命令用 `npm ci` 安装锁定的 Web 依赖，依次执行独立空卷、持久卷初始化、已有卷复跑。后两轮共用项目、卷和临时凭据。最后一轮先核验上一轮的调查、采集任务、恢复告警和证据持久性，再触发新调查。任一轮失败即停止，退出时清理临时项目和卷。只排查一轮时，可在 `make web-install` 后执行 `RELYTHRA_DEMO_BROWSER=true RELYTHRA_DEMO_SMOKE_SCENARIO=slow-sql make demo-smoke`。CI 仅对慢 SQL 矩阵启用浏览器，原有本地 `make demo-smoke` 默认不要求宿主机安装 Chrome。

每轮恢复后、清理前，Chrome 通过本轮 Web 服务 `http://127.0.0.1:23000` 打开报告中的 `/investigations/<id>`。也可继续使用 `/?investigation=<id>`。清理卷后，这些路径仅能在保留相应数据的实例上使用。

- 脚本逐条点击候选引用，核对时间线、详情 ID、SQL 日志正文所在面板和原始来源链接。再打开宿主机与 raw cgroup 内存、Grafana 告警、成功部署及同一部署事件与 Commit 对应的 GitHub Diff。无需手填时间窗。
- 浏览器仅向本轮 Web 服务发送 GET 请求，不跟随重定向。原始链接按证据快照核对，部分指向 Compose 内部地址，不会从浏览器访问这些服务。本地部署没有外部记录链接，仍保留部署事件 ID 和 Commit。容器样本不能证明服务归属。
- 成功时在对应报告目录写入 `slow-sql.png`。发生错误时先看命令输出中的失败阶段和诊断目录的 `README.txt`。Chrome 启动最多等待 30 秒，页面交互仍为 6 秒。报告目录中的 `slow-sql-browser.error.txt` 区分参数校验、启动、创建页面、请求拦截和后续验收步骤，并标记 Playwright 超时或一般错误，不输出原始异常。若详情、时间线或候选区显示加载错误，另存当时的错误提示 `slow-sql-alert.png`。清理前会尝试重新打开工作台，保存 `slow-sql-failure.png`，这一独立诊断进程总限时 55 秒（含启动）。截图仅取诊断区域并遮挡触发变化文本，尚无有效调查或无法定位诊断区域时仅截顶栏。截图不含日志、Diff 或原始来源面板。若本项目 Web 未运行、Chrome 不可用或截图超时，改记 `slow-sql-failure.error.txt`，保留原退出码。截图反映重新读取时的状态。分享前请检查图片和诊断文本。
- `report.json` 记录浏览器检查前的 API 断言结果。浏览器失败或缺少成功截图会使本轮失败，最终验收以命令退出码或 CI 结果为准。

## 成功验收报告

`make demo-smoke` 在所选场景的故障、证据、候选、恢复以及公共权限、隔离和重启断言通过后，保存一份验收报告。默认目录为 `${TMPDIR:-/tmp}/relythra-demo-smoke-artifacts/`，可通过 `RELYTHRA_DEMO_ARTIFACT_DIR` 指定根目录。每次运行使用新的 UTC 时间戳目录，报告包含以下文件。

- `report.json` 与 `report.md` 记录源 Commit、UTC 开始时间与数据采集结束时间、Compose 项目、卷模式、实际执行场景、调查 ID、Evidence 来源数量、实际调查状态和规则诊断状态。
- `runtime-context.json`、`runtime-timeline.json`、`runtime-diagnosis.json` 保存内存增长与目标不可用场景的只读 API 快照。
- `slow-sql-context.json`、`slow-sql-timeline.json`、`slow-sql-diagnosis.json` 保存慢 SQL 场景的快照，包括可核验的 Evidence 引用和原始来源链接。
- `images.txt` 保存本次 `docker compose images` 输出。镜像 ID 与源 Commit 用于复查本次演示构建。

`report.json` 从 `schema_version=2` 起在每个场景下保存 `rule_set_version`、`proof_policy_version`、`threshold_version` 和按证据 ID 排序的 `input_evidence`。`report.md` 汇总前三个版本及去重后的 Runtime 映射版本。要定位一次映射变更，按清单中每条 `evidence_id` 到对应时间线查 `query_parameters.mapping_version`。另可从 `input_evidence` 核对 `source_mapping_type` 和 `source_mapping_version`，Runtime 记录的该组字段对应底层 Prometheus 或 Loki。旧记录没有正整数版本时，清单省略相应字段。不同映射可能具有相同版本号，不能仅凭版本号识别映射。

脚本使用同一提交构建的 API。它会逐条核对两个请求返回的证据 ID、Runtime 映射版本和来源映射版本，并核对证据总数、候选证明策略和随规则集发布的阈值版本。如果两次读取之间新增了证据、清单错配或缺少版本字段，脚本会停止生成成功报告。此检查仅比对清单和版本，无法证明所有字段来自同一数据库事务。复查旧报告时请保留原始快照和源提交，旧版报告不会自动补写版本。

三轮 `make demo-smoke-repeat` 生成三份报告，卷模式依次为 `clean`、`persistent-first`、`existing-volume`。第一轮初始化独立空卷，第二轮初始化持久项目并保留卷，第三轮复用第二轮的项目、卷和凭据，报告附上复跑前已核验的历史 Investigation ID。历史证据和指标保留、容器重建导致的 cgroup 短暂重叠属于已有卷场景的预期差异；每轮继续执行相同的故障、恢复和证据断言。

Backend、Frontend、基础冒烟、四条场景验收链以及[内存增长](#内存增长诊断演练)与[错误配置](#错误配置诊断演练)各两条诊断演练可以同时启动。各 Compose 任务从同一提交独立构建镜像，不依赖前后端测试产物。基础冒烟执行 `make smoke`。干净环境与持久卷 Job 均使用 `runtime`、`slow-sql` 固定矩阵，形成四条独立演示链。干净环境执行 `RELYTHRA_DEMO_SMOKE_SCENARIO=<scenario> make demo-smoke`；持久卷执行同一场景的 `./scripts/demo-repeat-smoke.sh --persistent-only`，在同一 runner 顺序完成初始化与既有卷复跑，并复用项目、卷和凭据。

`RELYTHRA_DEMO_SMOKE_SCENARIO` 仅接受 `all`、`runtime`、`slow-sql`，默认 `all`。Runtime 场景保留内存历史窗口、增长采样、目标不可用告警与恢复；慢 SQL 场景保留真实发布、延迟告警、Deployment/GitHub/指标/日志/Runtime Evidence 与规则诊断。权限、数据库隔离、故障恢复和重启断言在两个场景都执行。Runtime 持久卷复跑要求历史调查采集完成、告警恢复、Prometheus/Loki/Runtime 三类来源及至少 8 条 Runtime Evidence；慢 SQL 和默认 all 保留五类来源要求。每种卷模式下两场景的断言并集覆盖原完整演示。CI 使用场景隔离拓扑，默认本地 `make demo-smoke-repeat` 继续顺序执行三轮全部场景，用于检查两个故障顺序执行的兼容性。

必需检查 `Compose smoke` 汇总 Backend、Frontend、基础冒烟和三个矩阵的结果，只有六项全部成功才通过。三个矩阵均使用 `fail-fast: false`，任何场景失败、取消或跳过都会阻止汇总通过；整次工作流被取消时，需要完成新一轮验收。最多可同时启动十一个任务，实际启动时间取决于可用 runner。即使前后端检查失败，Compose 任务也可能已在运行。

仅在 `runtime` 场景中，延迟样本预热后先执行权限、数据库隔离、缺表和停库恢复检查。期间 Prometheus 持续采集 cAdvisor 样本。两次恢复均成功且内存历史满足 240 秒要求后，才记录基线并注入内存增长。增长验证后的 90 秒等待、告警与恢复、最终重启检查保持不变。`slow-sql` 和默认 `all` 仍在故障演练结束后执行数据库检查。

同一 BuildKit 构建器上的 Go 服务共享模块下载层。各二进制的编译步骤依次使用加锁的 Go 编译缓存，避免冷启动时并发编译同一批依赖。缓存只用于提速，空缓存也能构建。不同 GitHub 托管 runner 之间不传递缓存、卷或凭据。

快照通过固定 API 路径限时读取，每个文件最多 1 MiB，复用现有脱敏器，目录权限为 `0700`，文件为 `0600`。API 不可用、非成功响应、JSON 不完整、调查归属不符或时间线被截断时，报告阶段返回失败并触发现有故障诊断采集。上下文、时间线和诊断分别读取，时间线分页快照与诊断证据上限继续生效。报告记录各请求读取时的真实状态，`smoke_assertions_passed` 表示报告生成前的脚本断言通过。新版 Worker 完成调查时还会保存独立的正式规则报告，见 [ADR 0014](adr/0014-rule-reports.md)。演示产物记录的是脚本请求时的实时诊断，不能据此证明终态报告已入库。Agent 不参与 v0 慢 SQL 验收。

慢 SQL 场景的 GitHub 使用隔离的 API 兼容 fixture。CI 在各场景演示步骤成功或失败后分别上传 `demo-smoke-artifacts-clean-<scenario>-<run_id>-<attempt>` 和 `demo-smoke-artifacts-persistent-<scenario>-<run_id>-<attempt>`，保留三天。每个干净环境产物包含一轮报告，每个持久卷产物包含两轮报告，全部成功时共六份单场景报告。报告只包含所选场景的 ID 与快照，默认 all 报告继续包含两个场景。报告生成失败时目录内可能仅有用于排查的部分快照，只有存在 `report.json` 才表示该轮成功报告已写出。日志及报告按公开数据处理，下载与分享前核对内容。

### 核验并行验收产物

Runtime 与慢 SQL 的每条场景链在演示成功后执行 `scripts/demo_matrix.py job`。干净环境要求一轮，持久卷要求同一 Compose 项目的两轮，复跑必须引用初始化轮的调查且产生一个新调查。开始时间只精确到秒，同一秒内结束后再开始有效。每轮核对实际检出提交、单一场景、卷模式、报告与镜像清单、三个 HTTP 快照及其状态码。用快照重新生成调查摘要，检查恢复、必要来源、至少八条 Runtime 记录和慢 SQL 候选。Runtime 允许证据不足。

校验失败会让对应矩阵任务失败。上传步骤仍会尝试保留现有文件，空目录也会失败。看到产物不代表任务成功。汇总任务检查六组结果，无需额外凭据或下载产物。每一轮的业务断言由演示本身负责。

在仓库根目录用以下命令复核一次完整运行。将 `run_id` 换成未过期的目标运行，`checkout_sha` 换成该运行 Checkout 步骤日志中的完整提交。push 使用主干提交，PR 使用当轮测试的合并提交，不能直接填写分支头。仅从可信运行下载到新的私有目录。

```bash
run_id="${RUN_ID:?set RUN_ID}"
checkout_sha="${CHECKOUT_SHA:?set CHECKOUT_SHA}"
out="$(mktemp -d)"
gh run view "$run_id" --json databaseId,attempt,event,headSha,startedAt,updatedAt,status,conclusion,jobs > "$out/run.json"
attempt="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["attempt"])' "$out/run.json")"
gh run download "$run_id" --pattern "demo-smoke-artifacts-*-$run_id-$attempt" --dir "$out/artifacts"
python3 scripts/demo_matrix.py run "$out/artifacts" "$out/run.json" "$checkout_sha"
```

整轮校验要求同一运行和尝试中 Runtime 与慢 SQL 的四份产物、六个不同调查以及全部十二个成功的任务（含汇总）。内存增长和错误配置演练在各自任务内验证，四份独立产物不放入上述校验目录。只重跑失败任务可能在不同尝试间分散产物，这时无法给出单次完整验收证明。命令不改变 GitHub 上的检查结果，失败时不输出原始快照。耗时取运行的 `startedAt` 至 `updatedAt`，任务起始偏移包含调度和依赖等待。工具不验证产物签名，完整诊断字段可按下节单独复算。

### 离线重算诊断

从可信的 CI 产物或本地演示中选择一轮成功报告。持久卷产物里有两个运行目录，请分别核对。将 `report_dir` 设为直接包含 `report.json` 的目录，在仓库根目录运行对应场景的命令。`all` 报告可分别执行两次。

```bash
go run ./cmd/relythra-replay "$report_dir" runtime
go run ./cmd/relythra-replay "$report_dir" slow-sql
```

已有编译好的 `relythra-replay` 时可直接传入相同的两个参数。编译需要 Go 和项目依赖。重算本身只读本地文件，无需数据库、监控服务或管理凭据。

1. 命令检查 `report.json` 的 `schema_version=2`、场景和规则集、阈值、证明策略版本。旧格式或版本不匹配时停止。请查阅 `source_commit` 确认应使用的规则代码。命令只校验提交号格式，不下载或执行报告指定的代码。
2. 从 `*-context.json` 读取已匹配的项目和服务登记，从 `*-timeline.json` 读取同一调查的完整第一页，最多 100 条证据。每个文件必须为不超过 1 MiB 的普通文件。缺少文件、符号链接、分页截断、来源统计或映射版本错配都会导致失败。
3. 使用与 API 和 Worker 相同的输入转换和规则执行诊断。按照 API 的脱敏方式处理输出后，比对 `*-diagnosis.json` 的整个 `data` 对象。字段顺序和请求 ID 不影响结果，数组顺序、诊断缺口、置信等级、证明与引用必须一致。

退出码 0 表示重算一致，`INCONCLUSIVE` 也可以复现。非零退出时请核对报告目录、版本和文件完整性，保留原始产物。此检查无法验证产物来源，也不能恢复脱敏前的原文、重建 Worker 终态事务或证明候选就是故障根因。

## 内存增长诊断演练

用已提交的干净检出，在专用本机 Docker Engine 上运行。需要 Linux 私有 cgroup v2、Compose v2.20+、Python 3.11+、Node.js 24 和 Chrome。使用本地 Unix Socket 上的 Docker context，清空外部 `DOCKER_HOST` 设置前先确认目标引擎。以下两条命令要分开执行，它们与 `make demo-smoke` 共用回环端口 23000、23001、23100、25432、28080、28081 和 29090。CI 使用独立 runner 并行执行。

```bash
make web-install
python3 -B scripts/demo_drill.py --scenario memory-growth --volumes clean
python3 -B scripts/demo_drill.py --scenario memory-growth --volumes persistent
```

每条命令创建随机项目、凭据、内网和空卷。持久卷模式先跑 `persistent-first`，停止并移除该项目的容器和网络，保留卷和凭据，在同一项目中跑 `existing-volume`。复跑前后按原时间点回查上一轮的工作集，重新读取已恢复的调查，核对历史报告和证据摘要。两轮之间先停止 Prometheus，确保旧副本可能在最后一次成功抓取后直接消失。演练专用 Prometheus 的单点回查上限为 15 秒，覆盖三次抓取间隔。这样既能在旧时间点取回原样本，又不会让退役容器的最后一个值占用下一轮的两条序列配额。此设置不改变 Worker 五分钟查询窗口和默认演示配置。

每轮都会执行以下检查。

1. 从同一提交构建两个 Inventory 副本。两个副本运行相同二进制，基线配置均为 `release-100`，库存读取返回 42。仅替换目标为 `release-102`，用实际起止时间、提交和版本登记成功部署。手工登记的证据仍为 `PARTIAL / UNVERIFIED`。
2. 每个副本限制为 0.5 CPU、256 MiB 内存、无额外交换空间、128 个 PID。第 90 和 210 秒左右分别保留 4 × 4 MiB，第九次请求必须返回 409。Prometheus 每 5 秒抓取容器自身的工作集。Grafana 每 10 秒比较同一标签序列与 330 秒前的值，增长超过 20 MiB 后通过签名 Webhook 告警。告警只携带通用摘要、作用域和随机轮次标识。诊断进程不读取场景答案。
3. Worker 以告警时间回看五分钟，按两分钟步长采集。目标必须连续两次至少增加 8 MiB，总增长至少 24 MiB，且两次分配分别落在相邻采样之间。对照的工作集极差最多 8 MiB。两条就绪序列必须在相同时间点关联正确的容器与版本。两侧均须保持健康且无重启。核对报告的服务、最低证明项和实际引用。单一指标只支持低置信度增长信号，不能确认内存泄漏、OOM 或发布因果。
4. Chrome 在告警中和恢复后分别打开同一调查，核对历史规则报告、支持证据、趋势和部署。演练脚本显式将目标替换回基线配置，要求新容器工作集至少回落 16 MiB、库存可读，且收到同一告警的 `RESOLVED`。核对封存报告摘要未变，时间线只增加恢复证据。空查询导致告警解除不能单独通过。

每条命令打印独立的 `relythra-drill-receipts-*` 目录。先核对退出码和 `summary.json` 中的 `passed`、`cleaned`，再按卷模式查看 `receipt.json`、`alert-*.png`、`FIRING.png` 和 `RESOLVED.png`。回执只记录筛选后的标识、时间、观测值与摘要，截图仅保留告警状态、候选标题、等级、证据编号和证明项。CI 单独上传 `diagnosis-memory-growth-<volume>-<run_id>-<attempt>`，保留三天。不得上传原始环境、私有目录或完整 API 响应。

成功、断言失败或可捕获的中断都会尝试清理本次项目，并检查容器、网络和卷是否清空。强制杀进程后，先根据日志中的随机项目名和 Compose 标签逐项核验归属，保留回执，禁止清理其他项目或运行全局 prune。停用演练只需停止运行此入口。

## 错误配置诊断演练

沿用[内存增长诊断演练](#内存增长诊断演练)的干净检出、Docker 环境、依赖、端口、资源限制及清理方式。在仓库根目录逐条执行。每轮要等待真实采样和告警，预留约十分钟，另计镜像构建时间。持久卷命令连续跑两轮。

```bash
make web-install
python3 -B scripts/demo_drill.py --scenario invalid-config --volumes clean
python3 -B scripts/demo_drill.py --scenario invalid-config --volumes persistent
```

1. 先登记健康的 `release-100`。目标三次读取库存均为 200，返回库存 42。Grafana 根据成功请求数发出单独的流量通知。Worker 在对应调查中成功查询配置错误日志，结果为空，封存报告为 `INCONCLUSIVE` 且无候选。Chrome 回读结果和部署。健康对照以真实请求为准，初期就绪历史可能不完整，空日志本身无法证明健康。
2. 在目标上发布 `release-103`，保留非法的 `DEMO_STOCK_TIMEOUT`。再重建并登记同一服务的健康副本，仍使用 `release-100` 和 2 秒超时。两边二进制相同。流量通知恢复后，在副本部署结束约 80、115、130 秒时分别核对目标返回 503、健康副本返回 200。配置错误只影响库存读取，两个副本的就绪检查都应通过。
3. Grafana 检测到三次失败并确认目标存在至少 350 秒的同标签历史后，通过签名 Webhook 触发新的调查。以告警开始时间为准，两个副本在前 300、180、60 秒均须就绪。首次采样在故障请求之前，`/stock` 错误率可以缺失或为实测零，后两次必须大于零。错误率来自服务级五分钟速率，包含健康流量。演练另行核对每个副本的实际计数。
4. 对照 `loki.service.config_errors.v1` 的三条日志与每次失败的时间、目标容器、版本和配置键。封存报告只能有一个 `LOW` 级 `CONFIGURATION_ERROR_LOG_SIGNAL` 候选。故障机制、服务实体和证明项 `configuration_error_log`、`configuration_key_identified` 须引用同一份日志。两次部署均可回查，但手工登记没有匹配的配置差异，`matching_configuration_change` 必须缺失，触发变更保持未知。
5. Chrome 在告警中和恢复后分别打开同一调查，核对证明项、日志引用、错误率趋势和两次部署。脚本将目标回滚到 `release-100`，确认库存恢复、对照继续成功、原告警已恢复、封存报告不变。复用卷时，脚本等上一轮失败离开五分钟日志窗口，复跑前后核对原健康调查、故障调查与证据摘要。

在命令打印的目录确认 `summary.json` 的 `passed` 和 `cleaned` 均为真。每轮的 `receipt.json` 包含 `healthy` 对照、`target` 与 `control` 的部署顺序、请求时间、`error_times` 与 `error_samples`、报告摘要和回滚记录。`healthy.png` 保存对照结论，其余四张截图与内存演练用途相同。CI 产物 `diagnosis-invalid-config-<volume>-<run_id>-<attempt>` 保留三天。只保留脱敏回执与局部截图，不上传原始日志或凭据。

## 独立故障发布演练

`make fault-smoke` 只在本机 Linux Docker 引擎的独立 `evaluation` profile 中运行。需要干净的已提交夹具及 Go 源码、Go、Python 3.9+、Compose v2.20+、私有 cgroup v2 和 Chrome。首次运行可能需要拉取固定摘要的 PostgreSQL 17 Alpine 镜像和 Go 依赖。只在专用开发机或临时 CI runner 上使用，禁止在生产或共享 Docker 引擎上运行。脚本拒绝非本地 Docker 端点、显式 `DOCKER_HOST`、冲突的 `COMPOSE_PROFILES` 和非演示环境标记。

```bash
make fault-smoke
python3 scripts/demo_faults.py --profile evaluation --scenario memory-growth
python3 scripts/demo_faults.py --profile evaluation --rounds 3
```

每个场景的每一轮都创建随机项目。PostgreSQL 关闭外部网络，Inventory 共享其回环网络。没有宿主端口、持久卷、控制面服务或 Docker socket 挂载。数据库从空 tmpfs 初始化一条库存。启动时校验所有 TCP 连接（含回环）均要求 SCRAM-SHA-256 认证，Inventory 只获得只读账户。每个容器限制为 0.5 CPU、256 MiB 内存、64 个进程和 2 MiB Docker 日志，根文件系统只读，数据库和业务日志 tmpfs 分别限 192 MiB 和 12 MiB。内存演练在受控上限内模拟泄漏，不耗尽宿主资源。

配置来自 [已提交版本](../test/evaluation/faults/)，同一提交构建一次 Inventory。各阶段重建容器，比对二进制 SHA-256 与实际生效的四个配置项。基线 `release-100` 和恢复期要求数据库就绪、三次串行 `GET /stock` 均返回 200 和库存 42、每次耗时低于 150 ms、累计数据库耗时低于 150 ms，并排除配置错误和异常内存增长。

| 场景 | 发布 | 触发与判据 |
| --- | --- | --- |
| `slow-sql` | `release-101` | 启用固定延迟查询。三次请求和对应指纹的成功 SQL 均至少 180 ms，累计数据库耗时至少 540 ms。 |
| `memory-growth` | `release-102` | 顺序保留八块 4 MiB 内存，工作集至少增加 16 MiB，三次请求正常。主动重启后工作集至少回落 16 MiB。该事件不能作为 OOM 证据。 |
| `invalid-config` | `release-103` | 将 `DEMO_STOCK_TIMEOUT` 设为非法时长。三次请求均返回 503 并各记录一条只含配置键的错误，数据库仍就绪。该参数只影响 Inventory 业务请求，未设置或空值默认为 2 秒，非空值须为大于 0 且不超过 2 秒的 Go 时长。 |

脚本直接读取 Prometheus 文本、结构化服务日志与 cgroup v2 的 `memory.current - inactive_file`，同时记录 UTC 时间窗、资源、流量、版本摘要、发布差异、查询指纹、重启和清理结果。数据库累计值含就绪探测。案例文件中的时间窗是契约样例，实际窗口见每轮 JSON。按固定顺序执行，不随机化。这里验证故障注入与恢复，不运行 Agent、写入 DeploymentEvent、调用外部数据源或计算诊断评分。

基线失败时不注入。触发超时、症状不足或恢复异常均返回失败。进入故障阶段后即使出错也会尝试重建基线，随后关闭本轮项目并释放临时凭据。查看终端输出的私有 `relythra-faults-*` 目录中的 JSON 和由实测数据生成的 HTML、PNG；中途故障只能保留已取得的数据。Chrome 生成图片每次限时 30 秒。仅截图超时会清理本次进程组并用全新的临时配置和输出路径重试一次，不重复注入或重跑业务断言。再次超时、进程异常退出、缺图或 PNG 头尾不完整都会使检查失败。CI 在 Backend 中跑每类一轮，单独保留 `inventory-evaluation-*` 工件三天。目录和 [案例](../test/evaluation/cases/) 只供评测进程使用，不挂载到业务或诊断容器，也不送入 Prompt。若进程被强制中断，先确认本轮随机项目名和容器标签，再仅清理对应项目。回退代码无需迁移数据库。

## 发布归因对照评测

先为 `RELYTHRA_TEST_DATABASE_URL` 指定专用 PostgreSQL 17 测试库，确认测试账户可创建和删除独立 schema。本地安装 Go 和 Git 后在仓库根目录运行 `make control-eval`。缺少测试库时命令失败。评测入口只在 `evaluation` 构建标签下编译进测试二进制，常规 API 和 Worker 没有注入入口。

### 运行方式

每轮启动真实的 Inventory HTTP 处理器并通过回环地址访问。库存依赖由测试替身提供。临时 Git 仓库提交三个配置版本，将同一个两秒超时依次写作 `2s`、`2000ms`、`2000000us`。启动新实例、确认存活并停止旧实例后，用实际起止时间登记 DeploymentEvent。基线在观察前就绪，回滚在观察后执行，只有观察期内的发布进入匹配。这里用配置内容摘要作为测试镜像标识，GitHub 结果封装本地 Commit 和 Diff，没有构建可发布镜像或访问外部服务。

三个场景使用相同的合成 Grafana 调查触发器。每次在新 schema 内经过实际的告警匹配、证据持久化、诊断和时间线 API，再用生产排名逻辑生成规则报告。请求状态、业务日志和查询耗时取自演示处理器。将各次探测值按先后放到十分钟回放窗口末端的两分钟采样点，更早的点使用基线。版本切换和日志保留实际时间。JSON 案例中的窗口定义相对时长，每轮以本次观测末端为锚点。

| 案例 | 现场与反证 | 必须满足 |
| --- | --- | --- |
| 健康发布 | 有发布、正常业务日志、查询指标及等价配置 Diff | 结果为 `INCONCLUSIVE`，没有发布归因 |
| 宿主机压力 | 回放同一宿主机的 CPU、负载、可用内存、容器启动时间和重启日志。共享库存依赖在发布前后分别增加 170 和 280 毫秒延迟 | 宿主机候选有两个独立来源组并进入前三。压力早于发布。慢查询候选引用三条资源反证，不能得出高置信发布结论 |
| 多部署 | 共享依赖在首发前中断，旧版本及两次新发布均返回 503。恢复依赖后当前版本直接恢复，随后回滚 | 工作台的部署列表和时间线保留两个独立事件，各自关联正确 Commit 和 Diff。诊断保持 `INCONCLUSIVE` |

宿主机和重启轨迹是确定性输入，不会给运行机器施压。演练检查系统能否识别备选解释，不能证明实际机器发生了资源耗尽。重启信号中缺乏完整实例身份的证据保留 `PARTIAL`。模板和场景真值只保留在[评测案例](../test/evaluation/cases/)与测试代码中，不加入运行时输入。每轮结束关闭本地实例并删除临时 schema。

### 如何复核结果

先按固定顺序做两轮预检。任一案例不稳定或真值隔离检查失败就拒绝进入正式阶段。正式阶段每类十轮，不含预检。终端打印私有临时目录，CI 的 Backend 保留 `release-controls-*` 工件三天。每份回执包含请求记录、部署、证据时间线、原始诊断、排名和判分。失败后优先检查 `Verified`、`Passed` 及对应测试日志。证据不全时不发布汇总，错误高置信会保留失败证据并让任务失败。

`summary.json` 中的每一对数字依次表示分子和分母。错误高置信率按全部 30 轮计算，正确弃答率按健康和多部署的 20 轮计算，宿主机前三命中率单独按 10 轮计算。一轮中只要出现错误高置信，即使也包含宿主机候选也不计命中。完整预检和 30 轮仅验证当前规则引擎的固定对照，不涉及模型、Prompt 或 v0/v1 对比。
