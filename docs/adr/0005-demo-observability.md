# ADR 0005：隔离的 Compose 示例业务与只读观测入口

- 状态：Accepted（Issue #6 的实现边界，待 PR 人工评审）
- 关联：Issue #1、#6；ADR 0001、0003、0004

## 问题与选择

M1 需要可重复的真实业务和观测数据，不能让演示故障损坏诊断数据库，也不能通过监控取得容器控制权限。

选择在基础 Compose 之上叠加 `demo.yaml`，保留无 Docker 开发方式和现有 smoke。orders 与 inventory 是独立构建的 Go 程序，共享最小 HTTP/telemetry 实现，调用链为 orders → inventory → demo PostgreSQL。业务数据库使用独立实例、卷和只读角色，诊断数据库不创建演示角色。示例请求只读库存，避免为基础观测演示加入业务写权限。

日志通过独立的命名卷保存有限轮转文件；Alloy 只读采集并向内网 Loki 写入。与直接读取 Docker JSON 日志相比，不需要宿主机 Docker 数据目录和 Docker Socket，Docker Desktop 上也能采集。只采集示例业务日志，不声称已经采集任意容器/控制面日志。缺失 service/host/container 的记录被显式丢弃并记录 Alloy drop counter，其余关联标签在源端固定。

Prometheus 与 Loki 原始接口不发布到宿主机，存储网络与诊断网络隔离。Nginx 网关校验独立只读 Bearer Token，仅转发 GET 白名单路径和 Loki 的只读 POST /loki/api/v1/query_range，拒绝 Push、Delete、Admin、Reload 等路径；Grafana 用此 Token 读取。Grafana 默认匿名 Viewer，仅在本地回环端口提供 UI；管理员密码单独注入，不能作为数据源凭据。网关和 Grafana 是本地可信演示边界，不构成公网多租户权限。

node_exporter 只读挂载 proc/sys，不启用额外 collectors。cAdvisor 不挂 Socket、不 privileged，使用只读 sys 和宿主机 cgroup namespace，输出原始 cgroup 指标。没有 Docker 元数据时，无法保证名称、镜像、Compose 标签和退出/OOM 事件，统一标记 `mapping_status=raw_cgroup_only`。宿主机标签 `demo-host` 是管理员声明的逻辑主机标识；Docker Desktop 采到的是 Linux VM，不能将它当作 macOS 宿主机。未来 #13 必须在映射与时效验证后才把 cgroup 证据关联服务；Kubernetes 不在范围内。

### Issue #13：显式容器身份映射

容器归属只接受管理员在版本化 Runtime 数据源映射中维护的精确 `(host_id, cgroup_id)` 项；项目、服务和环境继承该数据源映射的作用域。映射更新使用现有 `expected_version` 乐观并发契约，采集结果和 Evidence 查询参数记录实际使用的映射版本。未配置、未命中或超出所选 host 的 cgroup 继续保持 `raw_cgroup_only` 并产生数据缺口；日志中的容器 ID 不用于补全映射。该规则不证明容器健康，也不提供 Docker 实例列表、退出状态或经验证的健康 peer。

## 取舍

- 不引入 Docker API 或 privileged 来换取完整的容器身份信息；保留证据缺口，避免越权和错误关联。
- 示例日志文件保留当前及前一份（各 4 MiB），容器 stdout 各 2×5 MiB；Prometheus 24h/256 MB，Loki 24h。Loki 保留时间不是磁盘硬配额，Docker 数据盘仍需监控与人工容量管理。
- Grafana 预配置数据源、面板和 target-down 告警。部署回调、通知 Webhook 仅提供独立配置占位，告警推送和诊断创建留给后续 Issue。
- 版本固定到明确镜像版本/摘要，探针通过轻量派生镜像加入，保持无 shell 原镜像可运行。
- 不自动更新现有 demo 卷的 schema；缺失版本/种子时 inventory readiness 返回 503。保留卷后人工迁移/重建，禁止脚本静默清库。

## 风险与回滚

此改动为 high：只读宿主机目录仍包含敏感元数据，部署者必须信任镜像，不能把监控接口发布公网。Grafana 初始化脚本以 root 读取挂载 Secret 并准备数据卷，然后以 UID 472 启动。业务进程 UID 10001，诊断 Token 与演示读 Token 分离。

回滚只需停止 demo 叠加环境，继续基础 Compose 或无 Docker 入口；没有生产迁移变更。`demo.sh down` 保留全部卷，删除卷必须人工确认。专用 `demo-smoke.sh` 只销毁它自己创建的随机命名项目。

## 官方资料

- [Alloy 文件采集](https://grafana.com/docs/alloy/latest/reference/components/loki/loki.source.file/)
- [Grafana provisioning](https://grafana.com/docs/grafana/latest/administration/provisioning/)
- [Grafana 告警文件配置](https://grafana.com/docs/grafana/latest/alerting/set-up/provision-alerting-resources/file-provisioning/)
- [node_exporter 容器约束](https://github.com/prometheus/node_exporter#docker)
- [cAdvisor runtime flags](https://github.com/google/cadvisor/blob/master/docs/runtime_options.md)

## 安全复核补充

禁止整个宿主机 `/` bind 到容器，即使标记只读也可能间接暴露 Unix Socket；文件系统只读不等于 Socket API 只读。node_exporter 只挂 `/proc`、`/sys`，启用 CPU/meminfo/loadavg/time，禁用 filesystem collector；cAdvisor 仅挂 `/sys`。默认演示环境不采集磁盘容量。缺少读数时无法判断磁盘是否健康。

## 限定挂载点的磁盘观测

#240 使用独立、只读的外部采集器。Relythra 不执行磁盘探测命令，不启动特权进程，也不创建挂载。运维方只为一个已批准的本地数据分区分配固定逻辑名 `app-data`，在采集端将其绑定到指定主机的唯一挂载点。禁止将根目录、设备名或路径作为这个别名的动态参数。映射中分别授权以下两个模板才能获得诊断。现有映射保持原样。

- `prometheus.host.disk_capacity.v1` 读取 `job="relythra-disk"`。同一批次的 `relythra_filesystem_bytes` 应有 `kind="capacity"` 和 `kind="available"` 两条序列，分别记录总字节数和普通写入方可用字节数。另报不带 `kind` 的 `relythra_filesystem_observed_timestamp_seconds`，值为实际测量时间的 Unix 秒数。三个原始样本的抓取时间必须相同，且满足 `求值时刻 - 15 秒 < 测量时刻 ≤ 抓取时刻 ≤ 求值时刻`。建议每 5 秒同步更新，不能给缓存数据改写测量时间。指标必须有相同的 `instance` 公开别名。一个调查只接受一对完整、无歧义的序列。
- `loki.host.disk_writes.v1` 读取 `job="relythra-disk-events"`。独立的文件系统事件采集器仅为获准的目标服务投递固定文本 `write failed: ENOSPC`，附加实际写入方的 `writer_service` 与 `writer_instance` 公开别名。只允许采集器设置这些标签。不可由应用日志自由填报、从低空间指标推导或在 Relythra 查询其他服务的原始日志。每个别名在调查窗内应稳定且唯一。
- 两端都必须有相同的 `project`、`service`（有权查看事件的调查目标）、`env`、`host_id` 和 `mount_id="app-data"`。使用项目隔离的只读端点，禁止外部输入覆盖这些标签。身份绑定及采集时钟由运维方负责。不要上报原始路径、设备号、客户标识和凭据。接口只能选择模板，不能传入挂载点或查询文本。

在仓库根目录执行 `go test -count=1 -v ./internal/connector/prometheus ./internal/connector/loki ./internal/diagnosissnapshot -run TestDisk`。时间线夹具不需要数据库或宿主机文件。将 Prometheus 3.15.1 的 `promtool` 加入 PATH 后，同一命令还会用该引擎检查查询的时间边界，未安装时单独跳过这个子测试。生产接入仍需单独验证采集器的来源和授权，不能根据夹具推断真实主机的容量或故障。

## #245 私有工作集与诊断验收

在[内存增长演练](../demo.md#内存增长诊断演练)中，库存容器仅在打开 `DEMO_OBSERVE_WORKING_SET` 且私有 cgroup v2 根路径与 256 MiB 限额匹配时暴露自身 `memory.current - inactive_file`，缺失或异常不补零。独立抓取配置只包含两个库存副本，保留容器标识和版本，避免与 cAdvisor 重复计数。普通 Demo 与 Runtime 的身份授权规则不变。评测只在项目外部验证容器身份、配置和分配次数。应用不接收场景答案。

Grafana 在同一时间序列上比较 330 秒前的工作集，再取最大增量。这个偏移给现有五分钟回看窗口留出基线，未修改产品的时间窗或诊断阈值。Worker 的服务级增长候选只能引用采集到的趋势。独立对照和人工登记的部署供验收复核，不能据此提升报告置信等级。回滚由演练脚本显式执行，线上 Worker 不执行写操作。

## #246 配置日志与部署归因

[错误配置演练](../demo.md#错误配置诊断演练)使用同一二进制与已有版本化配置。独立的 Alloy 配置只读采集两个库存副本的日志，将应用 JSON 的 `msg` 原文作为 Loki 行，保留事件时间、服务、主机、容器、运行时和版本标签。这样可用现有固定模板核对实际错误和配置键，无需在采集器推断键名或向告警传入答案。此投影仅用于隔离演练，默认 Demo 的日志格式与 Worker 权限保持不变。

健康流量与失败流量分别触发签名通知。失败通知要求同一副本有足够历史，让五分钟窗口覆盖失败请求前后的就绪和错误率样本。较新的健康发布用于检验按时间误归因的风险。两个手工登记的部署都缺少可验证的配置差异，日志只能支持低置信度配置错误信号。脚本验证证据引用并主动回滚，诊断流程无权更改服务配置。
