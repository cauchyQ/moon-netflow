# MoonNetFlow

[![CI](https://github.com/cauchyQ/moon-netflow/actions/workflows/ci.yml/badge.svg)](https://github.com/cauchyQ/moon-netflow/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)
[![Mooncakes](https://img.shields.io/badge/mooncakes-cauchyQ%2Fmoon-netflow-blue)](https://mooncakes.io/packages/cauchyQ/moon-netflow)

MoonNetFlow 是纯 MoonBit 的 NetFlow v5/v9 流记录解析与采集库。路由器与交换机把流量聚合成流记录（五元组、字节数、包数、起止时间），通过 UDP 上报；本库把这些数据报解析成结构化记录，追踪 v9 模板生命周期、检测序号缺口、提取采样率，供流量审计、异常检测与带宽计费程序复用。

> Mooncakes 发布页使用同内容的 [README.mbt.md](README.mbt.md)（含 `moon check` 可校验的代码块）。

## 演示

![终端演示：生成 sampled 场景 → 回放 → Python 独立 oracle 逐字段核对 → --scale 采样还原报告 → 基准](docs/demo.gif)

真实终端录制（由 `python tools/make_demo_gif.py` 从 [docs/DEMO.md](docs/DEMO.md) 的真实输出渲染）。
完整文字记录见 [docs/DEMO.md](docs/DEMO.md)。

## 安装

```sh
moon add cauchyQ/moon-netflow@0.1.3
```

## 功能范围

- **v5**：固定 24 字节头 + 最多 30 条 48 字节记录；采样模式与间隔解析
- **v9**：模板流集、选项模板与选项数据、数据流集；模板缓存（超时、合法重传、未过期重定义拒绝）；企业字段；缩减编码；序号缺口诊断；117 个 IANA 字段类型码字典
- **采集**：跨数据报状态机（`Parser`），坏包不中断，全部计入统计与审计事件；多导出器会话表（`ExporterTable`）按来源地址隔离
- **过滤**：流过滤器（IPv4/IPv6 前缀、端口区间、协议、字节/包阈值）
- **报告**：Top-N（字节/包/发送端/接收端/端口）、协议与 TCP 标志分布、时间桶、直方图、会话矩阵、时长统计
- **导出**：CSV / JSON / JSONL / Prometheus 文本
- **合成导出**：固定种子的 13 种 v5/v9 场景（稳定、采样、模板重传、模板变更、乱序、突增、ICMP 突发、IPv6、企业字段、v5 采样、序号缺口、混合版本等）
- **回放**：`MOONFLOW1` 捕获文件格式，离线重放、回调与基准

本期不做 IPFIX（v10）、sFlow、流存储与告警投递。

## 从源码构建与验证

需要 MoonBit 工具链（0.1.20261207 或更高）。CLI 的 collect 子命令需要 UDP 支持。

```sh
moon check --deny-warn
moon test --deny-warn
moon build --deny-warn
```

## 快速开始

```sh
# 生成一个稳定流量捕获文件（200 条记录）
moon run --target js cmd/main -- mkv9 demo.cap stable 200 42

# 离线回放，输出汇总
moon run --target js cmd/main -- replay demo.cap

# 逐条输出记录（供独立核对）
moon run --target js cmd/main -- replay demo.cap --records > demo.jsonl
python tools/oracle.py check-capture demo.cap demo.jsonl

# 聚合报告（Top-N）
moon run --target js cmd/main -- report demo.cap 10 table

# 采样导出（sampled 场景）：按选项记录提取的采样率还原计数
moon run --target js cmd/main -- report demo.cap 10 table --scale

# 解析统计 + 模板缓存 + 审计摘要
moon run --target js cmd/main -- stats demo.cap

# 导出为 CSV / JSON 行 / Prometheus 文本
moon run --target js cmd/main -- export demo.cap csv
moon run --target js cmd/main -- export demo.cap prom

# 列出 v9 字段字典
moon run --target js cmd/main -- fields

# UDP 采集（最多 1000 个数据报，仅 native）
moon run cmd/collect -- 9996 1000
```

场景名见 `moon run --target js cmd/main -- scenarios`。

## 库 API 最小示例

```moonbit
///|
test "编码器构造 v9 数据报并解析" {
  let template = @netflow.standard_template(256)
  let values : Map[Int32, Bytes] = {
    1: @netflow.value_u32(1000L),   // IN_BYTES
    2: @netflow.value_u32(10L),     // IN_PKTS
    4: @netflow.value_u8(6),        // PROTOCOL = TCP
    7: @netflow.value_u16(12345),   // L4_SRC_PORT
    11: @netflow.value_u16(443),    // L4_DST_PORT
    8: @netflow.value_ipv4("10.0.0.1"),
    12: @netflow.value_ipv4("10.0.0.2"),
    22: @netflow.value_u32(100L),   // FIRST_SWITCHED
    21: @netflow.value_u32(200L),   // LAST_SWITCHED
  }
  let row = @netflow.encode_v9_row(template, values)
  let datagram = @netflow.concat_datagrams([
    @netflow.encode_v9_header(2, 1000L, 1734931216L, 1L, 1L),
    @netflow.encode_v9_template_flowset([template]),
    @netflow.encode_v9_data_flowset(256, [row]),
  ])
  let parser = @netflow.Parser::new()
  let records = parser.feed(datagram)
  inspect(records[0].src_addr, content="10.0.0.1")
}
```

## 测试与验证

- 字节级测试向量：手工构造、逐组 hex 注释，覆盖每个字段与边界（68 个测试）
- 独立 oracle：`tools/oracle.py` 用 Python 独立实现 v5/v9 解码，与 CLI 输出逐字段比对（CI 强制运行）
- 畸形包防御：截断、字段数超限、长度不符、序号跳变、模板重定义
- 流过滤器与多导出器会话：`filter.mbt`（前缀/端口/协议/阈值）与 `metrics.mbt`（按导出器隔离的解析表）
- 固定工作负载基准：`moon run --target js cmd/bench`（10000 条记录回放 + 报告聚合 + IPv6 解码）

完整验证记录见 [docs/VERIFICATION.md](docs/VERIFICATION.md)，设计文档见 [docs/DESIGN.md](docs/DESIGN.md)，
开发历程与心得见 [docs/JOURNEY.md](docs/JOURNEY.md)，变更记录见 [CHANGELOG.md](CHANGELOG.md)，
项目申报书见 [moon-netflow-项目申报书.md](moon-netflow-项目申报书.md)。

## 许可

Apache-2.0。依据 RFC 3954 与 Cisco NetFlow v5 公开格式说明原创实现，未复制任何现有实现代码。
