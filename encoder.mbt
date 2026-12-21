///|
/// 合成编码器：生成 v9 数据报与模板，供测试向量、基准与
/// 调用方联调使用。与解码器对偶，编码输出可被本库完整解析。

///|
/// 构造 v9 头。
pub fn encode_v9_header(
  count : Int32,
  sys_uptime_ms : Int64,
  unix_secs : Int64,
  sequence : Int64,
  source_id : Int64,
) -> Bytes {
  let w = WireWriter::new()
  w.u16(9)
  w.u16(count)
  w.u32(sys_uptime_ms)
  w.u32(unix_secs)
  w.u32(sequence)
  w.u32(source_id)
  w.finish()
}

///|
/// 构造 v9 模板流集（flowset_id=0）。
pub fn encode_v9_template_flowset(templates : Array[TemplateRecord]) -> Bytes {
  let w = WireWriter::new()
  w.u16(0)
  let body = encode_template_bodies(templates)
  w.u16(4 + body.length())
  w.bytes(body)
  w.finish()
}

///|
/// 构造 v9 选项模板流集（flowset_id=1）。
pub fn encode_v9_options_template_flowset(template : TemplateRecord) -> Bytes {
  let w = WireWriter::new()
  w.u16(1)
  let body = encode_options_template_body(template)
  w.u16(4 + body.length())
  w.bytes(body)
  w.finish()
}

///|
/// 构造 v9 数据流集。
pub fn encode_v9_data_flowset(
  template_id : Int32,
  rows : Array[Bytes],
) -> Bytes {
  let w = WireWriter::new()
  w.u16(template_id)
  let body = concat(rows)
  w.u16(4 + body.length())
  w.bytes(body)
  w.finish()
}

///|
/// 构造 v9 选项数据流集（flowset_id = 选项模板 id）。
pub fn encode_v9_options_data_flowset(
  template_id : Int32,
  rows : Array[Bytes],
) -> Bytes {
  let w = WireWriter::new()
  w.u16(template_id)
  let body = concat(rows)
  w.u16(4 + body.length())
  w.bytes(body)
  w.finish()
}

///|
/// 多个模板记录的流集体。
fn encode_template_bodies(templates : Array[TemplateRecord]) -> Bytes {
  let w = WireWriter::new()
  for t in templates {
    w.u16(t.template_id)
    w.u16(t.fields.length())
    for f in t.fields {
      if f.enterprise != 0L {
        w.u16(f.field_type | 0x8000)
        w.u16(f.length)
        w.u32(f.enterprise)
      } else {
        w.u16(f.field_type)
        w.u16(f.length)
      }
    }
  }
  w.finish()
}

///|
/// 选项模板记录体：模板 id、scope 总长、选项字段总长，随后
/// 依次写出 scope 字段与选项字段。
fn encode_options_template_body(t : TemplateRecord) -> Bytes {
  let scope_width = t.scope_len
  let option_width = t.fields.fold(init=0, fn(acc, f) { acc + f.length }) -
    scope_width
  let w = WireWriter::new()
  w.u16(t.template_id)
  w.u16(scope_width)
  w.u16(option_width)
  for f in t.fields {
    if f.enterprise != 0L {
      w.u16(f.field_type | 0x8000)
      w.u16(f.length)
      w.u32(f.enterprise)
    } else {
      w.u16(f.field_type)
      w.u16(f.length)
    }
  }
  w.finish()
}

///|
/// 按模板把字段值表编码成一行记录。缺失字段补零字节；
/// 变长值超宽时报 `BadFieldLength`。
pub fn encode_v9_row(
  template : TemplateRecord,
  values : Map[Int32, Bytes],
) -> Bytes raise NetflowError {
  let w = WireWriter::new()
  for f in template.fields {
    match values.get(f.field_type) {
      Some(raw) => {
        guard raw.length() <= f.length else {
          raise NetflowError::BadFieldLength(f.field_type, raw.length())
        }
        w.bytes(raw)
        for _ in 0..<(f.length - raw.length()) {
          w.u8(0)
        }
      }
      None =>
        for _ in 0..<f.length {
          w.u8(0)
        }
    }
  }
  w.finish()
}

///|
/// u8 字段值。
pub fn value_u8(v : Int32) -> Bytes {
  let w = WireWriter::new()
  w.u8(v)
  w.finish()
}

///|
/// u16 字段值。
pub fn value_u16(v : Int32) -> Bytes {
  let w = WireWriter::new()
  w.u16(v)
  w.finish()
}

///|
/// u32 字段值。
pub fn value_u32(v : Int64) -> Bytes {
  let w = WireWriter::new()
  w.u32(v)
  w.finish()
}

///|
/// u64 字段值。
pub fn value_u64(v : Int64) -> Bytes {
  let w = WireWriter::new()
  w.u64(v)
  w.finish()
}

///|
/// 点分十进制 IPv4 文本字段值。
pub fn value_ipv4(text : String) -> Bytes {
  value_u32(parse_ipv4(text))
}

///|
/// 定长字符串字段值（不足补零）。
pub fn value_str(text : String, width : Int32) -> Bytes {
  let raw = @utf8.encode(text)
  let w = WireWriter::new()
  w.bytes(raw)
  for _ in 0..<(width - raw.length()) {
    w.u8(0)
  }
  w.finish()
}

///|
/// 常用 v9 模板：9 个字段（字节、包、协议、端口、地址、时间）。
pub fn standard_template(template_id : Int32) -> TemplateRecord {
  {
    template_id,
    scope_len: 0,
    fields: [
      { field_type: 1, length: 4, enterprise: 0L, },
      { field_type: 2, length: 4, enterprise: 0L, },
      { field_type: 4, length: 1, enterprise: 0L, },
      { field_type: 7, length: 2, enterprise: 0L, },
      { field_type: 11, length: 2, enterprise: 0L, },
      { field_type: 8, length: 4, enterprise: 0L, },
      { field_type: 12, length: 4, enterprise: 0L, },
      { field_type: 22, length: 4, enterprise: 0L, },
      { field_type: 21, length: 4, enterprise: 0L, },
    ],
  }
}

///|
/// 采样选项模板：scope 为采样器 id（48，1 字节），选项为
/// 采样间隔（34，4 字节）与采样算法（35，1 字节）。
pub fn sampling_options_template(template_id : Int32) -> TemplateRecord {
  {
    template_id,
    scope_len: 1,
    fields: [
      { field_type: 48, length: 1, enterprise: 0L, },
      { field_type: 34, length: 4, enterprise: 0L, },
      { field_type: 35, length: 1, enterprise: 0L, },
    ],
  }
}

///|
/// 采样选项数据行。
pub fn sampling_options_row(
  sampler_id : Int32,
  interval : Int64,
  algorithm : Int32,
) -> Bytes {
  let w = WireWriter::new()
  w.u8(sampler_id)
  w.u32(interval)
  w.u8(algorithm)
  w.finish()
}

///|
/// 十六进制字符值（以码点计）；非法字符返回 -1。
fn hex_nibble(ch : Int32) -> Int32 {
  if ch >= 48 && ch <= 57 {
    ch - 48
  } else if ch >= 97 && ch <= 102 {
    ch - 87
  } else if ch >= 65 && ch <= 70 {
    ch - 55
  } else {
    -1
  }
}

///|
/// IPv6 文本解析为 8 个 16 位组（RFC 5952 压缩形式）。
/// 非法文本返回空数组。
pub fn parse_ipv6(text : String) -> Array[Int32] {
  let out : Array[Int32] = []
  let (left, right) = match text.split_once("::") {
    Some((l, r)) => (l, r)
    None => (text, "")
  }
  let left_groups : Array[StringView] = if left.is_empty() {
    []
  } else {
    left.split(":").collect()
  }
  let right_groups : Array[StringView] = if right.is_empty() {
    []
  } else {
    right.split(":").collect()
  }
  if left_groups.length() + right_groups.length() > 8 {
    return []
  }
  for g in left_groups {
    let v = parse_hex_group(g)
    guard v >= 0 else { return [] }
    out.push(v)
  }
  for _ in 0..<(8 - left_groups.length() - right_groups.length()) {
    out.push(0)
  }
  for g in right_groups {
    let v = parse_hex_group(g)
    guard v >= 0 else { return [] }
    out.push(v)
  }
  out
}

///|
/// 1–4 位十六进制组转整数；非法返回 -1。
fn parse_hex_group(g : StringView) -> Int32 {
  if g.is_empty() || g.length() > 4 {
    return -1
  }
  let mut v = 0
  for ch in g {
    let d = hex_nibble(Char::to_int(ch))
    if d < 0 {
      return -1
    }
    v = v * 16 + d
  }
  v
}

///|
/// RFC 5952 压缩形式 IPv6 文本字段值；非法文本返回全零。
pub fn value_ipv6(text : String) -> Bytes {
  let groups = parse_ipv6(text)
  let w = WireWriter::new()
  if groups.length() != 8 {
    for _ in 0..<16 {
      w.u8(0)
    }
  } else {
    for g in groups {
      w.u16(g)
    }
  }
  w.finish()
}

///|
/// `xx:xx:xx:xx:xx:xx` MAC 文本字段值；非法文本返回全零。
pub fn value_mac(text : String) -> Bytes {
  let w = WireWriter::new()
  let segs = text.split(":").collect()
  if segs.length() != 6 {
    for _ in 0..<6 {
      w.u8(0)
    }
    return w.finish()
  }
  for seg in segs {
    if seg.length() != 2 {
      return zero_mac()
    }
    let hi = hex_nibble(seg[0].to_int())
    let lo = hex_nibble(seg[1].to_int())
    if hi < 0 || lo < 0 {
      return zero_mac()
    }
    w.u8(hi * 16 + lo)
  }
  w.finish()
}

///|
/// 全零 6 字节 MAC。
fn zero_mac() -> Bytes {
  let w = WireWriter::new()
  for _ in 0..<6 {
    w.u8(0)
  }
  w.finish()
}

///|
/// 任意原始字节字段值（需调用方保证宽度一致）。
pub fn value_bytes(raw : Bytes) -> Bytes {
  let copy = Buffer::Buffer(capacity=raw.length())
  copy.write_bytesview(raw[:])
  copy.to_bytes()
}

///|
/// IPv6 常用模板：字节、包、协议、端口、IPv6 地址对、下一跳、时间。
pub fn ipv6_template(template_id : Int32) -> TemplateRecord {
  {
    template_id,
    scope_len: 0,
    fields: [
      { field_type: 1, length: 4, enterprise: 0L, },
      { field_type: 2, length: 4, enterprise: 0L, },
      { field_type: 4, length: 1, enterprise: 0L, },
      { field_type: 7, length: 2, enterprise: 0L, },
      { field_type: 11, length: 2, enterprise: 0L, },
      { field_type: 27, length: 16, enterprise: 0L, },
      { field_type: 28, length: 16, enterprise: 0L, },
      { field_type: 62, length: 16, enterprise: 0L, },
      { field_type: 22, length: 4, enterprise: 0L, },
      { field_type: 21, length: 4, enterprise: 0L, },
    ],
  }
}

///|
/// Cisco 企业字段模板（NBAR 应用名）：字节、包、地址对加
/// 企业字段 96（APPLICATION_NAME_C9，定长 16 字节）。
pub fn enterprise_template(template_id : Int32) -> TemplateRecord {
  {
    template_id,
    scope_len: 0,
    fields: [
      { field_type: 1, length: 4, enterprise: 0L, },
      { field_type: 2, length: 4, enterprise: 0L, },
      { field_type: 8, length: 4, enterprise: 0L, },
      { field_type: 12, length: 4, enterprise: 0L, },
      { field_type: 96, length: 16, enterprise: 9L, },
    ],
  }
}

///|
/// 多个选项模板的流集体（flowset_id=1）。
pub fn encode_v9_options_template_flowset_many(
  templates : Array[TemplateRecord],
) -> Bytes {
  let w = WireWriter::new()
  w.u16(1)
  let body = concat(templates.map(fn(t) { encode_options_template_body(t) }))
  w.u16(4 + body.length())
  w.bytes(body)
  w.finish()
}

///|
/// 把 v9 头与流集数组拼成完整数据报（与解码器对偶）。
pub fn encode_v9_datagram(
  header : V9Header,
  flowsets : Array[FlowSet],
) -> Bytes {
  let parts : Array[Bytes] = []
  parts.push(
    encode_v9_header(
      header.count,
      header.sys_uptime_ms,
      header.unix_secs,
      header.sequence,
      header.source_id,
    ),
  )
  for fs in flowsets {
    match fs {
      Template(templates) => parts.push(encode_v9_template_flowset(templates))
      OptionsTemplate(templates) =>
        parts.push(encode_v9_options_template_flowset_many(templates))
      Data(template_id, body) =>
        parts.push(encode_v9_data_flowset(template_id, [body]))
    }
  }
  concat(parts)
}

///|
/// 编码一条 48 字节 v5 记录（与 encode_v5 的逐记录编码一致）。
pub fn encode_v5_record(rec : FlowRecord) -> Bytes {
  let w = WireWriter::new()
  w.u32(parse_ipv4(rec.src_addr))
  w.u32(parse_ipv4(rec.dst_addr))
  w.u32(parse_ipv4(rec.next_hop))
  w.u16(rec.input_if)
  w.u16(rec.output_if)
  w.u32(rec.packets)
  w.u32(rec.octets)
  w.u32(rec.first_ms)
  w.u32(rec.last_ms)
  w.u16(rec.src_port)
  w.u16(rec.dst_port)
  w.u8(0)
  w.u8(rec.tcp_flags)
  w.u8(rec.protocol)
  w.u8(rec.tos)
  w.u16(rec.src_as)
  w.u16(rec.dst_as)
  w.u8(rec.src_mask)
  w.u8(rec.dst_mask)
  w.u16(0)
  w.finish()
}
