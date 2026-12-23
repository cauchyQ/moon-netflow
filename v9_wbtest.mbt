///|
/// v9 帧解析与记录解码测试：字节级向量、选项模板、企业字段、
/// 缩减编码与异常用例。

///|
test "v9 字节级向量：模板+数据流两条记录" {
  // 头 20 字节 + 模板流集 20 字节 + 数据流集 22 字节
  let datagram : Bytes = [
    0x00, 0x09, // version 9
     0x00, 0x02, // 2 个流集
     0x00, 0x00, 0xEA, 0x60, // sys_uptime_ms 60000
     0x67, 0x68, 0xF3, 0x10, // unix_secs 1734931216
     0x00, 0x00, 0x00, 0x01, // sequence 1
     0x00, 0x00, 0x00, 0x01, // source_id 1
    // 模板流集
     0x00, 0x00, // flowset_id 0
     0x00, 0x14, // length 20
     0x01, 0x00, // template_id 256
     0x00, 0x03, // 3 个字段
     0x00, 0x01, 0x00, 0x04, // IN_BYTES 4 字节
     0x00, 0x08, 0x00, 0x04, // IPV4_SRC_ADDR 4 字节
     0x00, 0x04, 0x00, 0x01, // PROTOCOL 1 字节
    // 数据流集（id = 模板 id）
     0x01, 0x00, // flowset_id 256
     0x00, 0x16, // length 22
     0x00, 0x00, 0x00, 0x64, // 记录 1: bytes 100
     0x0A, 0x00, 0x00, 0x01, // src 10.0.0.1
     0x06, // protocol TCP
     0x00, 0x00, 0x00, 0xC8, // 记录 2: bytes 200
     0x0A, 0x00, 0x00, 0x02, // src 10.0.0.2
     0x11, // protocol UDP
  ]
  let frames = decode_v9_frames(datagram)
  assert_eq(frames.header.version, 9)
  assert_eq(frames.header.count, 2)
  assert_eq(frames.header.sys_uptime_ms, 60000L)
  assert_eq(frames.header.unix_secs, 1734931216L)
  assert_eq(frames.header.sequence, 1L)
  assert_eq(frames.header.source_id, 1L)
  assert_eq(frames.flowsets.length(), 2)
  // 模板流集
  match frames.flowsets[0] {
    Template(templates) => {
      assert_eq(templates.length(), 1)
      assert_eq(templates[0].template_id, 256)
      assert_eq(templates[0].fields.length(), 3)
      assert_eq(templates[0].fields[0].field_type, 1)
      assert_eq(templates[0].fields[0].length, 4)
      assert_eq(templates[0].fields[1].field_type, 8)
      assert_eq(templates[0].fields[2].field_type, 4)
    }
    _ => fail("期望模板流集")
  }
  // 数据流集
  match frames.flowsets[1] {
    Data(id, body) => {
      assert_eq(id, 256)
      assert_eq(body.length(), 18)
    }
    _ => fail("期望数据流集")
  }
  // 通过 Parser 端到端解码
  let parser = Parser::new()
  let records = parser.feed(datagram)
  assert_eq(records.length(), 2)
  assert_eq(records[0].octets, 100L)
  assert_eq(records[0].src_addr, "10.0.0.1")
  assert_eq(records[0].protocol, 6)
  assert_eq(records[1].octets, 200L)
  assert_eq(records[1].src_addr, "10.0.0.2")
  assert_eq(records[1].protocol, 17)
  let stats = parser.stats()
  assert_eq(stats.malformed, 0)
  assert_eq(stats.records, 2)
}

///|
test "v9 缩减编码：IN_BYTES 以 2 字节导出" {
  // 模板声明 IN_BYTES 长度 2，按 RFC 缩减编码读出整数值
  let template : TemplateRecord = {
    template_id: 256,
    scope_len: 0,
    fields: [
      { field_type: 1, length: 2, enterprise: 0L, },
      { field_type: 8, length: 4, enterprise: 0L, },
    ],
  }
  let body : Bytes = [
    0x00, 0x64, // bytes 100（缩减为 2 字节）
     0x0A, 0x00, 0x00, 0x01, // src
  ]
  let records = decode_v9_records(template, body)
  assert_eq(records.length(), 1)
  assert_eq(records[0].octets, 100L)
  assert_eq(records[0].src_addr, "10.0.0.1")
}

///|
test "v9 选项模板与选项数据：采样信息提取" {
  let parser = Parser::new()
  // 模板 + 选项模板 + 选项数据 + 数据，全部由编码器构造
  let templates = encode_v9_template_flowset([standard_template(256)])
  let options = encode_v9_options_template_flowset(
    sampling_options_template(257),
  )
  let options_data = encode_v9_options_data_flowset(257, [
    sampling_options_row(7, 100L, 2),
  ])
  let header = encode_v9_header(3, 1000L, 1734931216L, 1L, 1L)
  ignore(parser.feed(concat([header, templates, options, options_data])))
  assert_eq(parser.sampling_interval(), 100L)
  assert_eq(parser.sampling_algorithm(), 2)
  let stats = parser.stats()
  assert_eq(stats.malformed, 0)
  assert_eq(stats.records, 0)
}

///|
test "v9 企业字段：以原始字节保留" {
  let template : TemplateRecord = {
    template_id: 256,
    scope_len: 0,
    fields: [{ field_type: 96, length: 8, enterprise: 9L, }],
  }
  let body : Bytes = [0x68, 0x74, 0x74, 0x70, 0x73, 0, 0, 0]
  let records = decode_v9_records(template, body)
  assert_eq(records.length(), 1)
  assert_eq(records[0].extra.get(96), Some(body))
  assert_eq(enterprise_name(9L), "Cisco")
}

///|
test "v9 字段字典抽查" {
  assert_true(field_spec(1) is Some(s) && s.name == "IN_BYTES" && s.length == 4)
  assert_true(
    field_spec(8) is Some(s) && s.name == "IPV4_SRC_ADDR" && s.length == 4,
  )
  assert_true(
    field_spec(27) is Some(s) && s.name == "IPV6_SRC_ADDR" && s.length == 16,
  )
  assert_true(field_spec(82) is Some(s) && s.length == 0)
  assert_true(field_spec(34) is Some(s) && s.name == "SAMPLING_INTERVAL")
  assert_true(field_spec(9999) is None)
  assert_true(cisco_field_spec(96) is Some(_))
  assert_true(cisco_field_spec(1) is None)
}

///|
test "模板流集含多个模板" {
  let datagram = concat([
    encode_v9_header(1, 0L, 0L, 0L, 0L),
    encode_v9_template_flowset([standard_template(256), standard_template(300)]),
  ])
  let frames = decode_v9_frames(datagram)
  match frames.flowsets[0] {
    Template(templates) => {
      assert_eq(templates.length(), 2)
      assert_eq(templates[0].template_id, 256)
      assert_eq(templates[1].template_id, 300)
    }
    _ => fail("期望模板流集")
  }
}

///|
test "截断的 v9 数据报" {
  let datagram = concat([
    encode_v9_header(2, 0L, 0L, 0L, 0L),
    encode_v9_template_flowset([standard_template(256)]),
  ])
  // 头声称 2 个流集，实际只有 1 个
  try decode_v9_frames(datagram) catch {
    NetflowError::Truncated(_, _) => ()
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected Truncated")
  }
}

///|
test "错误版本" {
  let w = WireWriter::new()
  w.u16(5)
  for _ in 0..<18 {
    w.u8(0)
  }
  try decode_v9_frames(w.finish()) catch {
    NetflowError::BadVersion(v) => assert_eq(v, 5)
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadVersion")
  }
}

///|
test "流集长度非法" {
  // 头声称 1 个流集，长度字段为 2（小于最小 4）
  let w = WireWriter::new()
  w.u16(9)
  w.u16(1)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u16(0)
  w.u16(2)
  try decode_v9_frames(w.finish()) catch {
    NetflowError::BadFlowSetLength(id, len) => {
      assert_eq(id, 0)
      assert_eq(len, 2)
    }
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadFlowSetLength")
  }
}

///|
test "模板字段数超限" {
  let w = WireWriter::new()
  w.u16(256)
  w.u16(129)
  for _ in 0..<129 {
    w.u16(1)
    w.u16(4)
  }
  let body = w.finish()
  try parse_template_flowset(body) catch {
    NetflowError::FieldCountTooMany(n) => assert_eq(n, 129)
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected FieldCountTooMany")
  }
}

///|
test "数据流集长度不是记录宽度整数倍" {
  let template = standard_template(256)
  let body : Bytes = [0x00, 0x00, 0x00, 0x64, 0x0A, 0x00] // 6 字节，宽度 29
  try decode_v9_records(template, body) catch {
    NetflowError::BadLength(width, rem) => {
      assert_eq(width, 29)
      assert_eq(rem, 6)
    }
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadLength")
  }
}
