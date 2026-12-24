///|
/// 黑盒测试：只使用公共 API，模拟外部调用方（文档示例与集成用法）。
/// 与 `_wbtest.mbt` 白盒测试互补，验证导出接口的可见性与契约。

///|
test "黑盒：编码器构造 v9 数据报并解析（README 示例）" {
  let template = @netflow.standard_template(256)
  let values : Map[Int32, Bytes] = {
    1: @netflow.value_u32(1000L),
    2: @netflow.value_u32(10L),
    4: @netflow.value_u8(6),
    7: @netflow.value_u16(12345),
    11: @netflow.value_u16(443),
    8: @netflow.value_ipv4("10.0.0.1"),
    12: @netflow.value_ipv4("10.0.0.2"),
    22: @netflow.value_u32(100L),
    21: @netflow.value_u32(200L),
  }
  let row = @netflow.encode_v9_row(template, values)
  let datagram = @netflow.concat_datagrams([
    @netflow.encode_v9_header(2, 1000L, 1734931216L, 1L, 1L),
    @netflow.encode_v9_template_flowset([template]),
    @netflow.encode_v9_data_flowset(256, [row]),
  ])
  let parser = @netflow.Parser::new()
  let records = parser.feed(datagram)
  assert_eq(records.length(), 1)
  assert_eq(records[0].src_addr, "10.0.0.1")
  assert_eq(records[0].dst_addr, "10.0.0.2")
  assert_eq(records[0].src_port, 12345)
  assert_eq(records[0].dst_port, 443)
  assert_eq(records[0].octets, 1000L)
  assert_eq(records[0].protocol, 6)
  assert_eq(records[0].flow_key(), "TCP/10.0.0.1:12345->10.0.0.2:443")
}

///|
test "黑盒：场景回放 + 汇总 + 过滤" {
  let scenario = @netflow.stable_v9(42L, 30)
  let parser = @netflow.Parser::new()
  let result = @netflow.replay_datagrams(scenario.datagrams, parser)
  assert_eq(result.records, 30)
  let summary = @netflow.summarize(result.decoded)
  assert_eq(summary.flows, 30)
  let filter = @netflow.FlowFilter::new().protocol(6)
  let tcp = @netflow.filter_records(result.decoded, filter)
  for r in tcp {
    assert_eq(r.protocol, 6)
  }
  let report = @netflow.full_report_json(result.decoded, 5, 100L)
  assert_true(
    report is { "summary": { "flows": Number(f, ..), .. }, .. } && f == 30.0,
  )
}

///|
test "黑盒：捕获文件写出与回放" {
  let scenario = @netflow.stable_v5(7L, 60)
  let writer = @netflow.CaptureWriter::new()
  for d in scenario.datagrams {
    writer.add(d)
  }
  let capture = writer.finish()
  let parser = @netflow.Parser::new()
  let result = @netflow.replay_capture(capture, parser)
  assert_eq(result.records, 60)
  assert_eq(result.malformed, 0)
}

///|
test "黑盒：多导出器会话隔离" {
  let table = @netflow.ExporterTable::new()
  let a = @netflow.stable_v9(1L, 20)
  let b = @netflow.stable_v9(2L, 10)
  for d in a.datagrams {
    ignore(table.feed("192.0.2.1:9995", d))
  }
  for d in b.datagrams {
    ignore(table.feed("192.0.2.2:9995", d))
  }
  assert_eq(table.count(), 2)
  assert_eq(table.aggregate_stats().records, 30)
}

///|
test "黑盒：quickcheck 属性——IPv4 文本编解码往返" {
  @quickcheck.check(
    fn(raw : Int32) {
      let u = raw.to_int64() & 0xffffffffL
      @netflow.parse_ipv4(@netflow.format_ipv4(u)) == u
    },
    count=200,
    seed=2026,
  )
}

///|
test "黑盒：quickcheck 属性——tcp_flags_text 幂等且非空" {
  @quickcheck.check(
    fn(flags : Int32) {
      let text = @netflow.tcp_flags_text(flags & 0xff)
      !text.is_empty() && @netflow.tcp_flags_text(flags & 0xff) == text
    },
    count=200,
    seed=2026,
  )
}
