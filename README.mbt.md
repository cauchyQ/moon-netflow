# MoonNetFlow

MoonNetFlow 是纯 MoonBit 的 NetFlow v5/v9 流记录解析与采集库。路由器与交换机把流量聚合成流记录（五元组、字节数、包数、起止时间），通过 UDP 上报；本库把这些数据报解析成结构化记录，追踪 v9 模板生命周期、检测序号缺口、提取采样率，供流量审计、异常检测与带宽计费程序复用。

## 功能范围

- **v5**：固定 24 字节头 + 最多 30 条 48 字节记录；采样模式与间隔解析
- **v9**：模板流集、选项模板与选项数据、数据流集；模板缓存（超时、合法重传、未过期重定义拒绝）；企业字段；缩减编码；序号缺口诊断
- **采集**：跨数据报状态机（`Parser`），坏包不中断，全部计入统计与审计事件
- **报告**：Top-N（字节/包/发送端/接收端/端口）、协议分布、流量汇总
- **合成导出**：固定种子的 v5/v9 场景（稳定、采样、模板重传、模板变更、乱序、突增、混合版本）
- **回放**：`MOONFLOW1` 捕获文件格式，离线重放与基准

本期不做 IPFIX（v10）、sFlow、流存储与告警投递。

## 安装与验证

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

# UDP 采集（最多 1000 个数据报，仅 native）
moon run cmd/collect -- 9996 1000
```

场景名见 `moon run --target js cmd/main -- scenarios`。

## 库 API 最小示例

```mbt nocheck
///|
test "解析一个 v9 数据报" {
  // 由编码器构造：模板 + 数据流集
  let datagram = concat_datagrams(
    @netflow.encode_v9_template_flowset([@netflow.standard_template(256)]),
    @netflow.encode_v9_data_flowset(256, [
      @netflow.encode_v9_row(@netflow.standard_template(256), value_map()),
    ]),
  )
  let parser = @netflow.Parser::new()
  let records = parser.feed(datagram)
  inspect(records.length(), content="1")
}
```

## 测试与验证

- 字节级测试向量：手工构造、逐组 hex 注释，覆盖每个字段与边界
- 独立 oracle：`tools/oracle.py` 用 Python 独立实现 v5/v9 解码，与 CLI 输出逐字段比对（CI 强制运行）
- 畸形包防御：截断、字段数超限、长度不符、序号跳变、模板重定义
- 流过滤器与多导出器会话：`filter.mbt`（前缀/端口/协议/阈值）与 `metrics.mbt`（按导出器隔离的解析表）
- 固定工作负载基准：`moon run --target js cmd/bench`（10000 条记录回放 + 报告聚合 + IPv6 解码）

完整验证记录见 [docs/VERIFICATION.md](docs/VERIFICATION.md)。

## 许可

Apache-2.0。依据 RFC 3954 与 Cisco NetFlow v5 公开格式说明原创实现，未复制任何现有实现代码。
