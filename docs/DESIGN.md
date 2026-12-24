# MoonNetFlow 设计文档

## 1. 目标与边界

解析 NetFlow v5/v9 流记录数据报，产出结构化流记录；提供 UDP 采集、离线解析、Top-N 报告与合成导出能力。

**本期不做**：IPFIX（v10，社区已有 moonipfix）、sFlow、流存储、告警投递、图形界面。

**代码量目标**：有效 MoonBit 生产代码 ≥ 4000 行（不含测试、注释、空白、内嵌 JS）。模块拆解见第 4 节，逐项有真实功能支撑。

## 2. 协议要点

### NetFlow v5（Cisco 文档格式）

- 头 24 字节：version(5)、count(≤30)、sys_uptime、unix_secs、unix_nsecs、flow_sequence、engine_type、engine_id、sampling_interval(低 2 位为模式)
- 记录 48 字节固定：srcaddr/dstaddr/nexthop、input/output ifIndex、dPkts/dOctets、First/Last、srcport/dstport、tcp_flags、prot、tos、src_as/dst_as、src_mask/dst_mask、pad
- 采样：sampling_interval 高 14 位为采样率，低 2 位为模式

### NetFlow v9（RFC 3954）

- 头 20 字节：version(9)、count、sys_uptime、unix_secs、sequence、source_id
- 流集（FlowSet）：头 4 字节（flowset_id + length），之后为记录
  - 模板流集 flowset_id=0：template_id(≥256)、field_count、每字段 type+length；可含多个模板；模板过期与重传
  - 选项模板 flowset_id=1：模板+scope 长度+scope 字段+选项字段
  - 数据流集：flowset_id=模板 id（≤255）；选项数据流集 id=1
- 字段字典（IANA 类型码）：IN_BYTES=1、IN_PKTS=2、PROTOCOL=4、TCP_FLAGS=6、L4_SRC_PORT=7、IPV4_SRC_ADDR=8、…、SAMPLING_INTERVAL=34、SAMPLING_ALGORITHM=35、FLOW_SAMPLER_ID=48；Cisco 企业扩展字段（enterprise bit，如 NBAR 应用名）
- 序号缺口：sequence 连续检查，报告丢包数；不重排序

## 3. 架构

```
moon-netflow/
├── moon.mod / moon.pkg        # 模块与包定义
├── model.mbt                  # 流记录模型、FlowSet 类型、错误类型、常量
├── v5.mbt                     # v5 头与记录解码
├── v9.mbt                     # v9 头、流集分帧、模板/数据/选项解码
├── fields.mbt                 # v9 字段字典与按类型分派解码
├── templates.mbt              # 模板缓存：超时、重传、键管理、上限
├── collector.mbt              # UDP 数据报入口、导出器状态、采样率、缺口诊断
├── report.mbt                 # Top-N、协议/端口分布、时间窗聚合
├── export.mbt                 # CSV/JSON/JSONL/Prometheus/文本输出
├── limits.mbt                 # 资源上限与畸形包防御
├── audit.mbt                  # 追踪诊断：模板事件、异常与缺口报告
├── replay.mbt                 # 文件/字节流批量解析（离线回放）
├── encoder.mbt                # v5/v9 合成编码器（测试向量与联调）
├── scenarios.mbt              # 固定种子场景：稳定、突增、采样、模板重传、乱序
├── metrics.mbt                # 多导出器会话表：隔离解析、聚合统计、空闲清理
├── filter.mbt                 # 流过滤器：地址前缀、端口、协议与阈值
├── cmd/main/                  # CLI：parse / replay / report / stats / export
├── cmd/collect/               # native UDP 采集入口
├── cmd/bench/                 # 固定工作负载基准
├── docs/                      # 算法与协议说明
└── tools/oracle.py            # Python 独立解码器（核对用，不计入行数）
```

纯 MoonBit 核心库 + CLI；Node.js 仅承担 JS 目标下 CLI 的套接字/文件读写；Python 只做独立核对。

## 4. 模块与行数（有效生产代码，实际统计）

| 文件 | 职责 | 行数 |
| --- | --- | ---: |
| model.mbt | 记录模型（五元组/计数/标志/速率/采样还原）、协议名、错误类型、格式化 | 245 |
| v5.mbt | v5 头+48 字节记录解码、采样模式解析、摘要与 JSON | 181 |
| v9.mbt | 头解析、流集分帧、模板/数据/选项流解码、选项记录切分 | 269 |
| fields.mbt | IANA 类型码字典（名称/宽度/描述/解码分派）+ Cisco 企业扩展子集 | 356 |
| templates.mbt | 模板缓存、超时/重传/键管理、逐出与容量统计 | 189 |
| collector.mbt | 数据报入口、导出器状态、序号缺口、采样率还原、状态 JSON | 418 |
| report.mbt | Top-N、协议/端口分布、时间桶、直方图、会话矩阵、时长统计 | 353 |
| export.mbt | CSV/JSON/JSONL/表格/Prometheus 输出与转义 | 154 |
| limits.mbt | 长度/字段数/模板数上限与防御（严格/宽松预设） | 100 |
| audit.mbt | 模板事件日志、缺口与畸形包报告、分类摘要 | 110 |
| replay.mbt | 批量文件/流解析、捕获拆分、回调式回放与错误汇总 | 154 |
| encoder.mbt | 合成 v5/v9 编码（与解码对偶，含 IPv6/MAC/企业字段与整报编码） | 384 |
| scenarios.mbt | 种子场景构造（稳定/采样/重传/重定义/乱序/突增/IPv6/企业/缺口等 13 种） | 507 |
| metrics.mbt | 多导出器会话表：隔离解析、跨导出器聚合、空闲清理 | 129 |
| filter.mbt | 流过滤器：IPv4/IPv6 前缀、端口区间、协议与阈值 | 178 |
| wire.mbt | 大端读写器与 hexdump/十六进制工具、数据报拼接 | 202 |
| cmd/main | parse/replay/report/stats/audit/export/fields/mkv9 子命令 | 367 |
| cmd/collect | native UDP 采集入口 | 67 |
| cmd/bench | 固定工作负载基准（4 种负载计时） | 99 |
| **合计** | | **4462** |

字段字典（fields.mbt）是最大单文件之一：v9 的实用价值正体现在字段覆盖上，每个字段条目含类型码、名称、固定/变长、语义描述与解码分派，是真实数据而非凑行数。

## 5. 测试与验证

- **字节级向量**：每个测试向量手工构造、附 hexdump 注释，覆盖每字段边界（如 v5 记录数 0/1/30、v9 多模板流集、选项模板采样率）
- **独立核对**：`tools/oracle.py` 用 Python 独立实现 v5/v9 解码，对同一批向量逐字段比对（CI 强制运行）
- **畸形包**：截断头/记录、字段数超限、长度不匹配、模板 id 冲突、序号跳变，断言错误分类而非崩溃
- **基准**：固定 10000 条记录负载，`moon bench` 排除随机生成与格式化；另有报告聚合与 IPv6 解码负载计时
- **验收命令**：`moon check/test/build --deny-warn`（native+js）、`moon fmt --check`、CLI 冒烟 + oracle 核对（75 个测试：白盒 + 黑盒 + quickcheck 属性全部通过）

## 6. 里程碑

- M1：model + v5 解析 + 字节级向量 + Python oracle（可运行）
- M2：v9 流集 + fields 字典 + templates（模板生命周期）
- M3：collector（UDP）+ report + export + CLI 三命令
- M4：encoder + scenarios + 基准 + CI + README + mooncakes 发布（≥4000 行达标）

## 7. 风险与对策

| 风险 | 对策 |
| --- | --- |
| v9 字段字典庞大，全覆盖耗时 | 覆盖 IANA 常用类型与 Cisco 高频企业字段；未识别字段保留原始字节并标记，字段字典可扩展 |
| UDP 丢包与乱序导致数据流不可解 | 序号缺口诊断 + 模板按 id 缓存；乱序数据流在模板未知时报"模板缺失"而非崩溃 |
| 恶意模板（超多字段/超长）打爆内存 | limits.mbt：模板数、字段数、流集长度、记录数四重上限，超限丢弃并计数 |
| 采样导出数值误导 | 采集时按 SAMPLING_INTERVAL/SAMPLING_ALGORITHM 还原并保留原始值，报告同时给出两者 |

## 8. 开源合规

依据 RFC 3954（IETF 公开规范）与 Cisco NetFlow 公开格式说明原创实现；不复制 goflow2/nfdump/netflume 等现有实现代码；这些项目仅作为行为对照的参考实现（独立核对时以字节级向量为准）。Apache-2.0 许可证。
