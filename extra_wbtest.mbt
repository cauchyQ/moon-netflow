///|
/// 扩展模块测试：聚合、过滤器、导出器表、编码辅助、场景与工具函数。

///|
test "bucket_by_time 按窗口聚合" {
  let records : Array[FlowRecord] = []
  for i in 0..<10 {
    let r = FlowRecord::empty()
    r.first_ms = (i % 2).to_int64() * 10L
    r.octets = 100L
    records.push(r)
  }
  let buckets = bucket_by_time(records, 10L)
  assert_eq(buckets.length(), 2)
  assert_eq(buckets[0].start_ms, 0L)
  assert_eq(buckets[1].start_ms, 10L)
  assert_eq(buckets[0].flows, 5)
  assert_eq(buckets[1].flows, 5)
}

///|
test "tcp_flags_text 字母映射" {
  assert_eq(tcp_flags_text(0x12), "SA")
  assert_eq(tcp_flags_text(0), "none")
  assert_eq(tcp_flags_text(0x01), "F")
  assert_eq(tcp_flags_text(0xff), "FSRPAUEC")
}

///|
test "flow_size_histogram 区间归并" {
  let records : Array[FlowRecord] = []
  for octets in [50L, 500L, 5000L, 50000L] {
    let r = FlowRecord::empty()
    r.octets = octets
    records.push(r)
  }
  let hist = flow_size_histogram(records, [100L, 1000L, 10000L])
  assert_eq(hist.length(), 4)
  let keys = hist.map(fn(e) { e.key })
  assert_true(keys.contains("0-99"))
  assert_true(keys.contains("100-999"))
  assert_true(keys.contains("1000-9999"))
  assert_true(keys.contains(">=10000"))
}

///|
test "duration_stats 与平均包长" {
  let records : Array[FlowRecord] = []
  for d in [10L, 20L, 30L] {
    let r = FlowRecord::empty()
    r.first_ms = 5L
    r.last_ms = 5L + d
    r.octets = 100L
    r.packets = 2L
    records.push(r)
  }
  let stats = duration_stats(records)
  assert_eq(stats.min_ms, 10L)
  assert_eq(stats.max_ms, 30L)
  assert_eq(stats.total_ms, 60L)
  assert_eq(avg_duration_ms(records), 20L)
  assert_eq(avg_packet_size(records), 50L)
}

///|
test "parse_ipv6 压缩形式" {
  assert_eq(parse_ipv6("2001:db8::1"), [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])
  assert_eq(parse_ipv6("::"), [0, 0, 0, 0, 0, 0, 0, 0])
  assert_eq(parse_ipv6("::1"), [0, 0, 0, 0, 0, 0, 0, 1])
  assert_eq(parse_ipv6("fe80::"), [0xfe80, 0, 0, 0, 0, 0, 0, 0])
  assert_eq(parse_ipv6("zz"), [])
  assert_eq(parse_ipv6("1:2:3:4:5:6:7:8:9"), [])
}

///|
test "value_ipv6 与 format_ipv6 对偶" {
  let bytes = value_ipv6("2001:db8::1")
  assert_eq(format_ipv6(bytes), "2001:db8::1")
  let all_zero = value_ipv6("::")
  assert_eq(format_ipv6(all_zero), "::")
}

///|
test "value_mac 与 format_mac 对偶" {
  let bytes = value_mac("aa:bb:cc:dd:ee:ff")
  assert_eq(format_mac(bytes), "aa:bb:cc:dd:ee:ff")
  assert_eq(format_mac(value_mac("00:00:00:00:00:00")), "00:00:00:00:00:00")
}

///|
test "hex_text 与 parse_hex 对偶" {
  let raw = Buffer::Buffer(capacity=4)
  raw.write_byte(b'x')
  raw.write_byte((0x00).to_byte())
  raw.write_byte((0xff).to_byte())
  let bytes = raw.to_bytes()
  assert_eq(hex_text(bytes), "7800ff")
  assert_eq(parse_hex("78 00 ff"), Some(bytes))
  assert_eq(parse_hex("78:00:ff"), Some(bytes))
  assert_eq(parse_hex("xyz"), None)
}

///|
test "hexdump 首行格式" {
  let raw = Buffer::Buffer(capacity=3)
  raw.write_byte(b'A')
  raw.write_byte(b'B')
  raw.write_byte(b'C')
  let dump = hexdump(raw.to_bytes())
  assert_true(dump.has_prefix("0000  41 42 43"))
  assert_true(dump.contains("|ABC|"))
}

///|
test "prefix_matches v4 与 v6" {
  assert_true(prefix_matches("10.0.0.5", "10.0.0.0/24"))
  assert_true(!prefix_matches("10.0.1.5", "10.0.0.0/24"))
  assert_true(prefix_matches("10.0.0.5", "10.0.0.5"))
  assert_true(prefix_matches("2001:db8::5", "2001:db8::/32"))
  assert_true(!prefix_matches("2001:db9::1", "2001:db8::/32"))
  assert_true(prefix_matches("2001:db8::5", ""))
}

///|
test "FlowFilter 条件组合" {
  let records : Array[FlowRecord] = []
  for i in 0..<4 {
    let r = FlowRecord::empty()
    r.src_addr = "10.0.0.\{i}"
    r.dst_addr = "192.168.1.1"
    r.src_port = 1000 + i
    r.dst_port = 443
    r.protocol = if i == 3 { 17 } else { 6 }
    r.octets = 1000L * (i + 1).to_int64()
    records.push(r)
  }
  let filter = FlowFilter::new()
    .src("10.0.0.0/24")
    .protocol(6)
    .src_ports(1000, 1002)
    .dst_ports(443, 443)
    .min_octets(1500L)
  let kept = filter_records(records, filter)
  assert_eq(kept.length(), 2)
  assert_eq(kept[0].src_addr, "10.0.0.1")
}

///|
test "ExporterTable 按导出器隔离" {
  let table = ExporterTable::new()
  let scenario = stable_v9(42L, 60)
  for d in scenario.datagrams {
    ignore(table.feed("10.0.0.1", d))
  }
  assert_eq(table.count(), 1)
  let stats = table.aggregate_stats()
  assert_eq(stats.records, 60)
  // 第二个导出器独立计数
  let scenario2 = stable_v9(43L, 20)
  for d in scenario2.datagrams {
    ignore(table.feed("10.0.0.2", d))
  }
  assert_eq(table.count(), 2)
  assert_eq(table.aggregate_stats().records, 80)
  // 模板独立
  assert_eq(table.parser("10.0.0.1").template_stats().templates, 1)
  assert_eq(table.parser("10.0.0.2").template_stats().templates, 1)
}

///|
test "ExporterTable purge_idle 清理" {
  let table = ExporterTable::new()
  let scenario = stable_v9(42L, 10)
  for d in scenario.datagrams {
    ignore(table.feed("a", d))
    ignore(table.feed("b", d))
  }
  // 两个导出器的 sys_uptime_ms 相同；purge 后应清空
  let purged = table.purge_idle(1000000000L)
  assert_eq(purged, 2)
  assert_eq(table.count(), 0)
  assert_eq(table.purged_count(), 2)
}

///|
test "ipv6_v9 场景解码" {
  let scenario = ipv6_v9(11L, 50)
  let parser = Parser::new()
  let result = replay_datagrams(scenario.datagrams, parser)
  assert_eq(result.records, 50)
  assert_eq(result.malformed, 0)
  assert_true(result.decoded[0].src_addr.contains(":"))
}

///|
test "enterprise_v9 场景解码保留企业字段" {
  let scenario = enterprise_v9(11L, 30)
  let parser = Parser::new()
  let result = replay_datagrams(scenario.datagrams, parser)
  assert_eq(result.records, 30)
  let extra = result.decoded[0].extra_fields()
  assert_true(extra.contains(96))
}

///|
test "icmp_flood_v9 场景解码" {
  let scenario = icmp_flood_v9(11L, 40)
  let parser = Parser::new()
  let result = replay_datagrams(scenario.datagrams, parser)
  assert_eq(result.records, 40)
  for r in result.decoded {
    assert_eq(r.protocol, 1)
  }
}

///|
test "v5_sampled 场景分片解码" {
  let scenario = v5_sampled(7L, 45)
  assert_eq(scenario.datagrams.length(), 2)
  let parser = Parser::new()
  let result = replay_datagrams(scenario.datagrams, parser)
  assert_eq(result.records, 45)
  assert_eq(parser.sampling_interval(), 100L)
  assert_eq(parser.sampling_algorithm(), 2)
}

///|
test "sequence_gap_v9 场景报告缺口" {
  let scenario = sequence_gap_v9(42L, 60)
  let parser = Parser::new()
  ignore(replay_datagrams(scenario.datagrams, parser))
  assert_true(parser.stats().sequence_gaps > 0)
}

///|
test "capture_datagrams 与 CaptureWriter 对偶" {
  let scenario = stable_v9(42L, 10)
  let writer = CaptureWriter::new()
  for d in scenario.datagrams {
    writer.add(d)
  }
  let capture = writer.finish()
  let datagrams = capture_datagrams(capture)
  assert_eq(datagrams.length(), scenario.datagrams.length())
  assert_eq(datagrams[0], scenario.datagrams[0])
}

///|
test "replay_capture_with 回调逐包调用" {
  let scenario = stable_v9(42L, 10)
  let writer = CaptureWriter::new()
  for d in scenario.datagrams {
    writer.add(d)
  }
  let parser = Parser::new()
  let mut seen = 0
  let result = replay_capture_with(writer.finish(), parser, fn(_i, _d) {
    seen += 1
  })
  assert_eq(seen, result.datagrams)
}

///|
test "csv_cell 与 prom_escape 转义" {
  assert_eq(csv_cell("plain"), "plain")
  assert_eq(csv_cell("a,b"), "\"a,b\"")
  assert_eq(csv_cell("a\"b"), "\"a\"\"b\"")
  assert_eq(prom_escape("a\"b\\c\n"), "a\\\"b\\\\c\\n")
}

///|
test "full_report_json 结构完整" {
  let scenario = stable_v9(42L, 30)
  let parser = Parser::new()
  let decoded = replay_datagrams(scenario.datagrams, parser).decoded
  let report = full_report_json(decoded, 5, 100L)
  assert_true(
    report is { "summary": { "flows": Number(f, ..), .. }, .. } && f == 30.0,
  )
  assert_true(report is { "top_by_octets": Array(top), .. } && !top.is_empty())
  assert_true(report is { "size_histogram": Array(h), .. } && !h.is_empty())
}

///|
test "known_field_types 字典一致性" {
  let types = known_field_types()
  for code in types {
    let spec = field_spec(code)
    assert_true(spec is Some(_))
  }
  // 严格升序
  for i in 1..<types.length() {
    assert_true(types[i] > types[i - 1])
  }
}

///|
test "field_is_counter 判定" {
  assert_true(field_is_counter(1))
  assert_true(field_is_counter(2))
  assert_true(field_is_counter(23))
  assert_true(!field_is_counter(8))
  assert_true(!field_is_counter(21))
}

///|
test "scale_counter 采样还原" {
  assert_eq(scale_counter(100L, 0L), 100L)
  assert_eq(scale_counter(100L, 1L), 100L)
  assert_eq(scale_counter(100L, 100L), 10000L)
}

///|
test "Parser reset 清零" {
  let scenario = stable_v9(42L, 10)
  let parser = Parser::new()
  ignore(replay_datagrams(scenario.datagrams, parser))
  assert_eq(parser.stats().records, 10)
  parser.reset()
  assert_eq(parser.stats().records, 0)
  assert_eq(parser.stats().datagrams, 0)
  assert_eq(parser.template_stats().templates, 0)
  assert_eq(parser.audit_events().length(), 0)
}

///|
test "Limits strict 校验合法流集" {
  let limits = Limits::strict()
  let scenario = stable_v9(42L, 40)
  let frames = decode_v9_frames(scenario.datagrams[0])
  limits.validate_v9_frames(frames) catch {
    e => fail("unexpected: \{Repr(e)}")
  }
}

///|
test "hex_uppercase 大写十六进制" {
  let raw = Buffer::Buffer(capacity=2)
  raw.write_byte((0xab).to_byte())
  raw.write_byte((0x0f).to_byte())
  assert_eq(hex_uppercase(raw.to_bytes()), "AB 0F")
}

///|
/// README 示例：编码器构造 v9 数据报并解析。
test "README 示例：编码器构造 v9 数据报并解析" {
  let template = standard_template(256)
  let values : Map[Int32, Bytes] = {
    1: value_u32(1000L),
    2: value_u32(10L),
    4: value_u8(6),
    7: value_u16(12345),
    11: value_u16(443),
    8: value_ipv4("10.0.0.1"),
    12: value_ipv4("10.0.0.2"),
    22: value_u32(100L),
    21: value_u32(200L),
  }
  let row = encode_v9_row(template, values)
  let datagram = concat_datagrams([
    encode_v9_header(2, 1000L, 1734931216L, 1L, 1L),
    encode_v9_template_flowset([template]),
    encode_v9_data_flowset(256, [row]),
  ])
  let parser = Parser::new()
  let records = parser.feed(datagram)
  assert_eq(records.length(), 1)
  assert_eq(records[0].src_addr, "10.0.0.1")
  assert_eq(records[0].octets, 1000L)
}
