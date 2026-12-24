# MoonNetFlow 项目申报书
**基本信息**
- 项目名称：MoonNetFlow：基于 MoonBit 的 NetFlow v5/v9 流记录解析与采集库
- 参赛者：cauchyQ
- 联系方式：13009453635
- GitHub 仓库：https://github.com/cauchyQ/moon-netflow
- 项目方向：网络数据处理 / 工具库；原创实现（依据 RFC 3954 与 Cisco NetFlow 公开格式说明，非移植）
- 开源许可证：Apache-2.0
**项目简介**
路由器与交换机把流量聚合成流记录（五元组、字节数、包数、起止时间）经 UDP 上报。MoonNetFlow 将其稳定解析为结构化记录：v5 固定格式直接解码；v9 按模板追踪动态字段，处理模板过期、重传与序号缺口，并按采样率还原真实流量；存储、告警与展示由调用方决定。
**预期使用场景**
1. 出口异常流量检测：按字节数 Top-N 与协议分布发现突增，作为 DDoS/挖矿外联检测的数据源。
2. 多部门带宽分摊：按网段聚合周期流量输出 CSV 供计费分摊，采样导出按采样率还原字节数。
3. 离线取证与回放：tcpdump 捕获文件离线解析，无需重新部署采集器。
**核心功能与实现**
- v5：24 字节头 + 48 字节固定记录；v9：模板/数据/选项流、企业字段、超时重传、序号缺口诊断、117 个 IANA 字段
- 采集器：UDP 分帧、模板缓存、导出器统计、畸形包防御、多导出器会话隔离
- 报告：Top-N、时间桶、直方图、会话矩阵；CSV/JSON/JSONL/Prometheus 导出
- 合成导出器：固定种子 13 种场景；流过滤器（前缀/端口/阈值）；纯 MoonBit 核心 + CLI（collect/parse/replay/report/stats/export）
**实现计划**
M1 模型与 v5 解析（字节级向量）；M2 v9 流集与字段字典；M3 采集器、报告与 CLI；M4 合成导出器、独立 Python 核对、CI 与基准。有效 MoonBit 生产代码 ≥ 4000 行（测试/注释/空白不计）。
**交付与验收**
- 交付 MoonBit 库、CLI、README、字节级测试向量、独立核对脚本，发布到 Mooncakes
- 验收：`moon check/test/build --deny-warn`（native+js）全绿；CI 格式化与接口检查、场景冒烟与基准；Python 独立解码器逐字段一致
**参考与许可**
依据 [RFC 3954](https://www.rfc-editor.org/rfc/rfc3954) 与 Cisco NetFlow v5 公开格式说明原创实现，未复制现有实现代码；Apache-2.0 发布。
