///|
/// 模板缓存、采集器跨数据报行为、报告聚合、编码往返、
/// 场景与回放测试。

///|
test "模板缓存：注册、查找、统计与重复定义" {
  let cache = TemplateCache::new()
  let t = standard_template(256)
  cache.register(t, 1000L, 30000L)
  assert_eq(cache.count(), 1)
  assert_true(cache.lookup(256) is Some(_))
  assert_true(cache.lookup(257) is None)
  // 同字段重传：刷新 TTL，不报错
  cache.register(t, 2000L, 30000L)
  assert_eq(cache.stats().retransmissions, 1)
  // 同 id 不同字段：重定义报错
  let changed : TemplateRecord = {
    template_id: 256,
    scope_len: 0,
    fields: [{ field_type: 1, length: 8, enterprise: 0L, }],
  }
  try cache.register(changed, 3000L, 30000L) catch {
    NetflowError::DuplicateTemplate(id) => assert_eq(id, 256)
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected DuplicateTemplate")
  }
  let stats = cache.stats()
  assert_eq(stats.redefinitions, 1)
  assert_eq(stats.hits, 1)
  assert_eq(stats.misses, 1)
  assert_eq(stats.templates, 1)
}

///|
test "模板缓存：过期清理与重传" {
  let cache = TemplateCache::new()
  cache.register(standard_template(256), 1000L, 1000L)
  assert_eq(cache.expire(2000L), 1)
  assert_eq(cache.count(), 0)
  // 过期后重传应成功
  cache.register(standard_template(256), 2000L, 1000L)
  assert_eq(cache.count(), 1)
  assert_eq(cache.stats().expirations, 1)
}

///|
test "模板缓存：容量上限逐出" {
  let cache = TemplateCache::new(max_templates=2)
  cache.register(standard_template(256), 1000L, 30000L)
  cache.register(standard_template(257), 2000L, 30000L)
  cache.register(standard_template(258), 3000L, 30000L)
  assert_true(cache.count() <= 2)
  assert_true(cache.stats().evictions >= 1)
}

///|
test "采集器：序号缺口与导出器重启" {
  let parser = Parser::new()
  let scenario = stable_v9(42L, 60)
  // 喂第 1 与第 3 个数据报（序号 1、3）
  ignore(parser.feed(scenario.datagrams[0]))
  ignore(parser.feed(scenario.datagrams[2]))
  assert_true(parser.stats().sequence_gaps >= 1)
  // 导出器重启：接近上限后回绕到 0
  let parser2 = Parser::new()
  let mut datagram = concat([encode_v9_header(0, 1000L, 0L, 0x7fffffffL, 1L)])
  ignore(parser2.feed(datagram))
  datagram = concat([encode_v9_header(0, 1000L, 0L, 0L, 1L)])
  ignore(parser2.feed(datagram))
  assert_eq(parser2.stats().sequence_gaps, 0)
}

///|
test "采集器：数据流先于模板" {
  let parser = Parser::new()
  let scenario = stable_v9(42L, 60)
  // 跳过模板数据报，直接喂第二个
  ignore(parser.feed(scenario.datagrams[1]))
  let stats = parser.stats()
  assert_eq(stats.records, 0)
  assert_eq(stats.unknown_templates, 1)
  assert_true(parser.audit_events().length() >= 1)
}

///|
test "采集器：v5 数据报经 Parser" {
  let parser = Parser::new()
  let scenario = stable_v5(42L, 30)
  let records = parser.feed(scenario.datagrams[0])
  assert_eq(records.length(), 30)
  assert_eq(parser.stats().v5_datagrams, 1)
  assert_eq(parser.stats().malformed, 0)
}

///|
test "采集器：不支持版本计入 malformed" {
  let parser = Parser::new()
  let w = WireWriter::new()
  w.u16(7)
  for _ in 0..<30 {
    w.u8(0)
  }
  let records = parser.feed(w.finish())
  assert_eq(records.length(), 0)
  assert_eq(parser.stats().malformed, 1)
}

///|
test "报告：Top-N 排序与并列键" {
  let recs : Array[FlowRecord] = []
  let a = FlowRecord::empty()
  a.src_addr = "10.0.0.1"
  a.octets = 100L
  a.packets = 10L
  recs.push(a)
  let b = FlowRecord::empty()
  b.src_addr = "10.0.0.2"
  b.octets = 300L
  b.packets = 5L
  recs.push(b)
  let c = FlowRecord::empty()
  c.src_addr = "10.0.0.3"
  c.octets = 100L
  c.packets = 7L
  recs.push(c)
  let top = top_by_octets(recs, 2)
  assert_eq(top.length(), 2)
  assert_eq(top[0].octets, 300L)
  // 并列时按键升序
  let all = top_by_octets(recs, 10)
  assert_eq(all[1].octets, 100L)
  assert_eq(all[2].octets, 100L)
  let summary = summarize(recs)
  assert_eq(summary.flows, 3)
  assert_eq(summary.packets, 22L)
  assert_eq(summary.octets, 500L)
}

///|
test "报告：协议分布与端口聚合" {
  let recs : Array[FlowRecord] = []
  let a = FlowRecord::empty()
  a.protocol = 6
  a.dst_port = 80
  a.octets = 10L
  recs.push(a)
  let b = FlowRecord::empty()
  b.protocol = 6
  b.dst_port = 443
  b.octets = 20L
  recs.push(b)
  let c = FlowRecord::empty()
  c.protocol = 17
  c.dst_port = 53
  c.octets = 30L
  recs.push(c)
  let protos = protocol_distribution(recs)
  assert_eq(protos.length(), 2)
  let ports = top_ports(recs, 10)
  assert_eq(ports.length(), 3)
}

///|
test "编码：v9 行编码往返" {
  let template = standard_template(256)
  let values : Map[Int32, Bytes] = {
    1: value_u32(9000L),
    2: value_u32(42L),
    4: value_u8(6),
    7: value_u16(12345),
    11: value_u16(80),
    8: value_ipv4("10.0.0.1"),
    12: value_ipv4("10.0.0.2"),
    22: value_u32(1000L),
    21: value_u32(2000L),
  }
  let row = encode_v9_row(template, values)
  let records = decode_v9_records(template, row)
  assert_eq(records.length(), 1)
  assert_eq(records[0].octets, 9000L)
  assert_eq(records[0].packets, 42L)
  assert_eq(records[0].protocol, 6)
  assert_eq(records[0].src_port, 12345)
  assert_eq(records[0].dst_port, 80)
  assert_eq(records[0].src_addr, "10.0.0.1")
  assert_eq(records[0].dst_addr, "10.0.0.2")
  assert_eq(records[0].first_ms, 1000L)
  assert_eq(records[0].last_ms, 2000L)
}

///|
test "编码：缺失字段补零" {
  let template = standard_template(256)
  let values : Map[Int32, Bytes] = { 1: value_u32(7L) }
  let row = encode_v9_row(template, values)
  let records = decode_v9_records(template, row)
  assert_eq(records[0].octets, 7L)
  assert_eq(records[0].src_addr, "0.0.0.0")
}

///|
test "场景：全部场景可解码且行为符合预期" {
  let scenarios = all_scenarios(42L)
  assert_eq(scenarios.length(), 8)
  for s in scenarios {
    let parser = Parser::new()
    let mut records = 0
    for d in s.datagrams {
      records += parser.feed(d).length()
    }
    match s.name {
      "stable-v9" => {
        assert_eq(records, 200)
        assert_eq(parser.stats().malformed, 0)
      }
      "sampled-v9" => {
        assert_eq(records, 200)
        assert_eq(parser.sampling_interval(), 100L)
      }
      "template-retransmit-v9" => assert_eq(records, 200)
      "template-change-v9" => {
        // 未过期重定义被拒绝，缓存保留原模板，数据继续解码
        assert_eq(records, 200)
        assert_eq(parser.stats().malformed, 0)
        assert_true(parser.template_stats().redefinitions >= 1)
      }
      "reorder-v9" => {
        // 模板在最后，仅最后一个数据报可解码（20 条）
        assert_eq(records, 20)
        assert_true(parser.stats().unknown_templates >= 1)
      }
      "surge-v9" => {
        assert_eq(records, 200)
        let top = top_by_octets(
          (fn() {
            let p = Parser::new()
            let out : Array[FlowRecord] = []
            for d in s.datagrams {
              for r in p.feed(d) {
                out.push(r)
              }
            }
            out
          })(),
          1,
        )
        assert_true(top.length() > 0)
        assert_true(top[0].octets > 100000L)
      }
      "stable-v5" => {
        assert_eq(records, 200)
        assert_eq(parser.stats().v5_datagrams, 7)
      }
      "mixed-versions" => {
        assert_eq(records, 200)
        assert_true(parser.stats().v5_datagrams > 0)
        assert_true(parser.stats().v9_datagrams > 0)
      }
      _ => ()
    }
  }
}

///|
test "场景：固定种子完全确定性" {
  let a = stable_v9(42L, 100)
  let b = stable_v9(42L, 100)
  assert_eq(a.datagrams.length(), b.datagrams.length())
  for i in 0..<a.datagrams.length() {
    assert_eq(a.datagrams[i], b.datagrams[i])
  }
}

///|
test "回放：捕获文件往返" {
  let scenario = stable_v9(42L, 100)
  let writer = CaptureWriter::new()
  for d in scenario.datagrams {
    writer.add(d)
  }
  let parser = Parser::new()
  let result = replay_capture(writer.finish(), parser)
  assert_eq(result.datagrams, scenario.datagrams.length())
  assert_eq(result.records, 100)
  assert_eq(result.malformed, 0)
}

///|
test "回放：坏魔数" {
  let parser = Parser::new()
  let bad : Bytes = [0x4E, 0x4F, 0x4E, 0x53, 0x45, 0x4E, 0x53, 0x45, 0x31, 0x00]
  try replay_capture(bad, parser) catch {
    NetflowError::BadVersion(v) => assert_eq(v, 0)
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadVersion")
  }
}

///|
test "回放：截断的长度前缀" {
  let parser = Parser::new()
  let writer = CaptureWriter::new()
  writer.add(encode_v9_header(0, 0L, 0L, 0L, 0L))
  let bytes = writer.finish()
  // 切掉最后 2 字节
  let truncated = bytes[:bytes.length() - 2].to_owned()
  try replay_capture(truncated, parser) catch {
    NetflowError::Truncated(_, _) => ()
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected Truncated")
  }
}
