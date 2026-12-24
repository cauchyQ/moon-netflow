# Changelog

## [0.1.3] - 2026-12-23

### Added
- 终端演示：`docs/DEMO.md`（真实运行记录）与 `docs/demo.gif`（终端风格动画，`tools/make_demo_gif.py` 可复现）；README 新增「演示」章节
- README 链接开发历程、变更记录与演示

### Changed
- `cmd/bench` 毫秒输出保留 1 位小数

## [0.1.2] - 2026-12-23

### Added
- `report --scale`：按选项数据提取的采样间隔还原创记录的包数/字节数（落实申报书"采样导出按采样率还原"承诺）
- `FlowRecord::scale_by_sampling(interval)` 公共方法
- 黑盒测试 `moon-netflow_test.mbt`（仅公共 API，模拟外部调用方）+ quickcheck 属性测试（IPv4 编解码往返、TCP flags 幂等）
- `CHANGELOG.md` 与开发历程文档 `docs/JOURNEY.md`

### Fixed
- `cmd/collect`：UDP 采集从单 `Parser` 改为 `ExporterTable`，按来源地址隔离模板与序号会话（多台设备共用监听端口时不再串扰）

## [0.1.1] - 2026-12-23

### Added
- 公开 `concat_datagrams` 公共 API；README 库示例改为可运行代码并由测试覆盖
- `moon.mod` 补充 `repository` 字段（消除 mooncakes 发布警告）

### Changed
- 新增 GitHub 展示用 `README.md`（徽章 + 快速开始）；`README.mbt.md` 保留给 mooncakes 渲染

## [0.1.0] - 2026-12-23

首个公开版本。

### Added
- NetFlow v5 解析（24 字节头 + 48 字节记录、采样模式）
- NetFlow v9 解析（流集分帧、模板/选项模板/选项数据、企业字段、117 个 IANA 字段类型字典）
- 模板缓存（超时、合法重传、未过期重定义拒绝、容量逐出）；序号缺口诊断；采样率提取
- `Parser` 跨数据报状态机（坏包不中断，计入统计与审计事件）；`ExporterTable` 多导出器会话表
- 流过滤器（IPv4/IPv6 前缀、端口区间、协议、字节/包阈值）
- 聚合报告：Top-N、协议与 TCP 标志分布、时间桶、直方图、会话矩阵、时长统计
- 导出：CSV / JSON / JSONL / Prometheus 文本
- 合成编码器（v5/v9 对偶、IPv6/MAC/企业字段）与 13 种固定种子场景
- `MOONFLOW1` 捕获文件回放（含回调式 API）
- CLI：parse / replay / report / stats / audit / export / fields / version / mkv9；
  native UDP 采集 `cmd/collect`；四负载基准 `cmd/bench`
- 字节级测试向量、Python 独立 oracle、GitHub Actions CI、验证报告 `docs/VERIFICATION.md`
- 发布到 mooncakes.io：`cauchyQ/moon-netflow@0.1.0`
