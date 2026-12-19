///|
/// M1 测试：v5 字节级向量、编码往返、异常与边界用例。
/// 向量为手工构造，逐组注释字段含义；Python oracle 对同一批
/// 字节做独立解码核对（见 tools/oracle.py）。

///|
test "v5 字节级向量：两条记录逐字段核对" {
  // 24 字节头 + 2 × 48 字节记录，手工构造
  let datagram : Bytes = [
    0x00, 0x05, // version 5
     0x00, 0x02, // count 2
     0x00, 0x00, 0xEA, 0x60, // sys_uptime_ms 60000
     0x67, 0x68, 0xF3, 0x10, // unix_secs 1734931216
     0x00, 0x00, 0x00, 0x00, // unix_nsecs 0
     0x00, 0x00, 0x00, 0x01, // flow_sequence 1
     0x00, // engine_type 0
     0x00, // engine_id 0
     0x04, 0x02, // sampling_raw: 模式 2，间隔 256
    // 记录 1
     0x0A, 0x00, 0x00, 0x01, // src 10.0.0.1
     0x0A, 0x00, 0x00, 0x02, // dst 10.0.0.2
     0x0A, 0x00, 0x00, 0xFE, // nexthop 10.0.0.254
     0x00, 0x07, // input_if 7
     0x00, 0x08, // output_if 8
     0x00, 0x00, 0x00, 0x2A, // dPkts 42
     0x00, 0x00, 0x23, 0x28, // dOctets 9000
     0x00, 0x00, 0x03, 0xE8, // First 1000
     0x00, 0x00, 0x07, 0xD0, // Last 2000
     0x30, 0x39, // srcport 12345
     0x00, 0x50, // dstport 80
     0x00, // pad1 0
     0x1B, // tcp_flags FIN+SYN+ACK
     0x06, // protocol TCP
     0x00, // tos 0
     0xFC, 0x00, // src_as 64512
     0xFC, 0x01, // dst_as 64513
     0x18, // src_mask 24
     0x00, // dst_mask 0
     0x00, 0x00, // pad2 0
    // 记录 2
     0xC0, 0xA8, 0x01, 0x0A, // src 192.168.1.10
     0x08, 0x08, 0x08, 0x08, // dst 8.8.8.8
     0x00, 0x00, 0x00, 0x00, // nexthop 0.0.0.0
     0x00, 0x01, // input_if 1
     0x00, 0x02, // output_if 2
     0x00, 0x00, 0x00, 0x05, // dPkts 5
     0x00, 0x00, 0x00, 0x64, // dOctets 100
     0x00, 0x00, 0x01, 0xF4, // First 500
     0x00, 0x00, 0x02, 0xEE, // Last 750
     0x27, 0x10, // srcport 10000
     0x01, 0xBB, // dstport 443
     0x00, // pad1 0
     0x00, // tcp_flags 0
     0x11, // protocol UDP
     0x00, // tos 0
     0x00, 0x00, // src_as 0
     0x00, 0x00, // dst_as 0
     0x00, // src_mask 0
     0x00, // dst_mask 0
     0x00, 0x00, // pad2 0
  ]
  let d = decode_v5(datagram)
  assert_eq(d.version, 5)
  assert_eq(d.count, 2)
  assert_eq(d.sys_uptime_ms, 60000L)
  assert_eq(d.unix_secs, 1734931216L)
  assert_eq(d.unix_nsecs, 0L)
  assert_eq(d.flow_sequence, 1L)
  assert_eq(d.engine_type, 0)
  assert_eq(d.engine_id, 0)
  assert_eq(d.sampling_mode(), 2)
  assert_eq(d.sampling_interval(), 256)
  assert_eq(d.records.length(), 2)
  let r1 = d.records[0]
  assert_eq(r1.src_addr, "10.0.0.1")
  assert_eq(r1.dst_addr, "10.0.0.2")
  assert_eq(r1.next_hop, "10.0.0.254")
  assert_eq(r1.input_if, 7)
  assert_eq(r1.output_if, 8)
  assert_eq(r1.packets, 42L)
  assert_eq(r1.octets, 9000L)
  assert_eq(r1.first_ms, 1000L)
  assert_eq(r1.last_ms, 2000L)
  assert_eq(r1.src_port, 12345)
  assert_eq(r1.dst_port, 80)
  assert_eq(r1.tcp_flags, 0x1B)
  assert_eq(r1.protocol, 6)
  assert_eq(r1.tos, 0)
  assert_eq(r1.src_as, 64512)
  assert_eq(r1.dst_as, 64513)
  assert_eq(r1.src_mask, 24)
  assert_eq(r1.dst_mask, 0)
  let r2 = d.records[1]
  assert_eq(r2.src_addr, "192.168.1.10")
  assert_eq(r2.dst_addr, "8.8.8.8")
  assert_eq(r2.src_port, 10000)
  assert_eq(r2.dst_port, 443)
  assert_eq(r2.protocol, 17)
  assert_eq(r2.packets, 5L)
  assert_eq(r2.octets, 100L)
  assert_eq(r2.first_ms, 500L)
  assert_eq(r2.last_ms, 750L)
}

///|
/// 构造一条固定内容 v5 数据报（编码往返与异常用例共用）。
fn sample_v5() -> Bytes {
  let w = WireWriter::new()
  w.u16(5)
  w.u16(1)
  w.u32(60000L)
  w.u32(1734931216L)
  w.u32(0L)
  w.u32(1L)
  w.u8(0)
  w.u8(0)
  w.u16(0)
  // 一条记录
  w.u32(0x0A000001L)
  w.u32(0x0A000002L)
  w.u32(0L)
  w.u16(7)
  w.u16(8)
  w.u32(42L)
  w.u32(9000L)
  w.u32(1000L)
  w.u32(2000L)
  w.u16(12345)
  w.u16(80)
  w.u8(0)
  w.u8(0x1B)
  w.u8(6)
  w.u8(0)
  w.u16(64512)
  w.u16(64513)
  w.u8(24)
  w.u8(0)
  w.u16(0)
  w.finish()
}

///|
test "v5 编码往返：encode_v5(decode_v5(x)) 与原字节一致" {
  let bytes = sample_v5()
  let d = decode_v5(bytes)
  assert_eq(encode_v5(d), bytes)
}

///|
test "v5 空数据报（count=0）" {
  let w = WireWriter::new()
  w.u16(5)
  w.u16(0)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u8(0)
  w.u8(0)
  w.u16(0)
  let d = decode_v5(w.finish())
  assert_eq(d.count, 0)
  assert_eq(d.records.length(), 0)
}

///|
test "v5 采样字段解析" {
  let w = WireWriter::new()
  w.u16(5)
  w.u16(0)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u8(0)
  w.u8(0)
  w.u16(0x0402)
  let d = decode_v5(w.finish())
  assert_eq(d.sampling_mode(), 2)
  assert_eq(d.sampling_interval(), 256)
  let w2 = WireWriter::new()
  w2.u16(5)
  w2.u16(0)
  w2.u32(0L)
  w2.u32(0L)
  w2.u32(0L)
  w2.u32(0L)
  w2.u8(0)
  w2.u8(0)
  w2.u16(0)
  let d2 = decode_v5(w2.finish())
  assert_eq(d2.sampling_mode(), 0)
  assert_eq(d2.sampling_interval(), 0)
}

///|
test "截断的头部" {
  let w = WireWriter::new()
  for _ in 0..<10 {
    w.u16(0)
  }
  try decode_v5(w.finish()) catch {
    NetflowError::Truncated(need, have) => {
      assert_eq(need, 24)
      assert_eq(have, 20)
    }
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected Truncated")
  }
}

///|
test "截断的记录" {
  let w = WireWriter::new()
  w.u16(5)
  w.u16(2)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u8(0)
  w.u8(0)
  w.u16(0)
  // 只有一条记录的 48 字节
  for _ in 0..<48 {
    w.u8(0)
  }
  try decode_v5(w.finish()) catch {
    NetflowError::Truncated(need, have) => {
      assert_eq(need, 120)
      assert_eq(have, 72)
    }
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected Truncated")
  }
}

///|
test "错误版本" {
  let w = WireWriter::new()
  w.u16(9)
  w.u16(0)
  for _ in 0..<20 {
    w.u8(0)
  }
  try decode_v5(w.finish()) catch {
    NetflowError::BadVersion(v) => assert_eq(v, 9)
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadVersion")
  }
}

///|
test "记录数超限" {
  let w = WireWriter::new()
  w.u16(5)
  w.u16(31)
  for _ in 0..<20 {
    w.u8(0)
  }
  try decode_v5(w.finish()) catch {
    NetflowError::BadCount(c) => assert_eq(c, 31)
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadCount")
  }
}

///|
test "长度不符（多余尾字节）" {
  let base = sample_v5()
  let buf = Buffer::Buffer(capacity=base.length() + 1)
  buf.write_bytesview(base[:])
  buf.write_byte(0x00)
  let bytes = buf.to_bytes()
  try decode_v5(bytes) catch {
    NetflowError::BadLength(expect, actual) => {
      assert_eq(expect, 72)
      assert_eq(actual, 73)
    }
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadLength")
  }
}

///|
test "填充字节非零" {
  // 与 sample_v5 相同，但 pad1（记录内第 33 字节）置为 1
  let w = WireWriter::new()
  w.u16(5)
  w.u16(1)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u8(0)
  w.u8(0)
  w.u16(0)
  w.u32(0x0A000001L)
  w.u32(0x0A000002L)
  w.u32(0L)
  w.u16(0)
  w.u16(0)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u32(0L)
  w.u16(0)
  w.u16(0)
  w.u8(1) // pad1 非零
  w.u8(0)
  w.u8(0)
  w.u8(0)
  w.u16(0)
  w.u16(0)
  w.u8(0)
  w.u8(0)
  w.u16(0)
  try decode_v5(w.finish()) catch {
    NetflowError::BadLength(_, _) => ()
    _ => fail("意外错误类型")
  } noraise {
    _ => fail("expected BadLength for nonzero pad1")
  }
}

///|
test "format_ipv4" {
  assert_eq(format_ipv4(0x0A000001L), "10.0.0.1")
  assert_eq(format_ipv4(0L), "0.0.0.0")
  assert_eq(format_ipv4(0xFFFFFFFFL), "255.255.255.255")
  assert_eq(format_ipv4(0xC0A8010AL), "192.168.1.10")
}

///|
test "format_ipv6" {
  let all_zero : Bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
  assert_eq(format_ipv6(all_zero), "::")
  let loopback : Bytes = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  assert_eq(format_ipv6(loopback), "::1")
  let fe80 : Bytes = [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  assert_eq(format_ipv6(fe80), "fe80::1")
  let doc : Bytes = [0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
  assert_eq(format_ipv6(doc), "2001:db8::1")
  let no_zero : Bytes = [
    0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1,
  ]
  assert_eq(format_ipv6(no_zero), "2001:db8:0:1:0:1:0:1")
}

///|
test "protocol_name" {
  assert_eq(protocol_name(6), "TCP")
  assert_eq(protocol_name(17), "UDP")
  assert_eq(protocol_name(1), "ICMP")
  assert_eq(protocol_name(58), "ICMPv6")
  assert_eq(protocol_name(132), "SCTP")
  assert_eq(protocol_name(99), "99")
}
