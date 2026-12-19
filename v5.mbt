///|
/// NetFlow v5 数据报。固定 24 字节头，之后最多 30 条 48 字节记录。
pub struct V5Datagram {
  version : Int32
  count : Int32
  sys_uptime_ms : Int64
  unix_secs : Int64
  unix_nsecs : Int64
  flow_sequence : Int64
  engine_type : Int32
  engine_id : Int32
  sampling_raw : Int32
  records : Array[FlowRecord]
}

///|
/// 采样模式：0/1 表示未采样，2 表示按包采样，3 表示按时间采样。
pub fn V5Datagram::sampling_mode(self : V5Datagram) -> Int32 {
  self.sampling_raw & 3
}

///|
/// 采样间隔：sampling_raw 的高 14 位。未采样时为 0。
pub fn V5Datagram::sampling_interval(self : V5Datagram) -> Int32 {
  self.sampling_raw >> 2
}

///|
/// v5 头固定长度（字节）。
pub const V5_HEADER_LEN : Int32 = 24

///|
/// v5 单条记录固定长度（字节）。
pub const V5_RECORD_LEN : Int32 = 48

///|
/// v5 数据报允许的最大记录数。
pub const V5_MAX_COUNT : Int32 = 30

///|
/// 解析一个 NetFlow v5 数据报。
///
/// 头与记录均为网络字节序。长度必须与声明完全一致：
/// 更短报 `Truncated`，更长报 `BadLength`；记录数超过 30 报
/// `TooManyRecords`；版本不是 5 报 `BadVersion`。
pub fn decode_v5(datagram : Bytes) -> V5Datagram raise NetflowError {
  guard datagram.length() >= V5_HEADER_LEN else {
    raise NetflowError::Truncated(V5_HEADER_LEN, datagram.length())
  }
  let r = WireReader::new(datagram)
  let version = r.u16()
  guard version == 5 else { raise NetflowError::BadVersion(version) }
  let count = r.u16()
  guard count <= V5_MAX_COUNT else { raise NetflowError::BadCount(count) }
  let sys_uptime_ms = r.u32()
  let unix_secs = r.u32()
  let unix_nsecs = r.u32()
  let flow_sequence = r.u32()
  let engine_type = r.u8()
  let engine_id = r.u8()
  let sampling_raw = r.u16()
  let expect = V5_HEADER_LEN + count * V5_RECORD_LEN
  guard datagram.length() >= expect else {
    raise NetflowError::Truncated(expect, datagram.length())
  }
  guard datagram.length() == expect else {
    raise NetflowError::BadLength(expect, datagram.length())
  }
  let records : Array[FlowRecord] = []
  for _ in 0..<count {
    records.push(decode_v5_record(r))
  }
  {
    version,
    count,
    sys_uptime_ms,
    unix_secs,
    unix_nsecs,
    flow_sequence,
    engine_type,
    engine_id,
    sampling_raw,
    records,
  }
}

///|
/// 从当前读取位置解析一条 48 字节 v5 记录。
fn decode_v5_record(r : WireReader) -> FlowRecord raise NetflowError {
  let src_addr = format_ipv4(r.u32())
  let dst_addr = format_ipv4(r.u32())
  let next_hop = format_ipv4(r.u32())
  let input_if = r.u16()
  let output_if = r.u16()
  let packets = r.u32()
  let octets = r.u32()
  let first_ms = r.u32()
  let last_ms = r.u32()
  let src_port = r.u16()
  let dst_port = r.u16()
  let pad1 = r.u8()
  let tcp_flags = r.u8()
  let protocol = r.u8()
  let tos = r.u8()
  let src_as = r.u16()
  let dst_as = r.u16()
  let src_mask = r.u8()
  let dst_mask = r.u8()
  let pad2 = r.u16()
  guard pad1 == 0 else { raise NetflowError::BadLength(1, pad1) }
  guard pad2 == 0 else { raise NetflowError::BadLength(1, pad2) }
  {
    src_addr,
    dst_addr,
    next_hop,
    input_if,
    output_if,
    packets,
    octets,
    first_ms,
    last_ms,
    src_port,
    dst_port,
    tcp_flags,
    protocol,
    tos,
    src_as,
    dst_as,
    src_mask,
    dst_mask,
    extra: Map([]),
  }
}

///|
/// 构造一条 v5 数据报（编码器与测试向量用）。
pub fn encode_v5(d : V5Datagram) -> Bytes {
  let w = WireWriter::new()
  w.u16(d.version)
  w.u16(d.count)
  w.u32(d.sys_uptime_ms)
  w.u32(d.unix_secs)
  w.u32(d.unix_nsecs)
  w.u32(d.flow_sequence)
  w.u8(d.engine_type)
  w.u8(d.engine_id)
  w.u16(d.sampling_raw)
  for rec in d.records {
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
  }
  w.finish()
}

///|
/// 协议号常用名称。未知协议返回十进制文本。

///|
/// 采样模式文本。
pub fn V5Datagram::sampling_mode_text(self : V5Datagram) -> String {
  match self.sampling_mode() {
    0 | 1 => "unsampled"
    2 => "packet-sampling"
    3 => "time-sampling"
    _ => "unknown"
  }
}

///|
/// 引擎类型常用名称（Cisco v5 惯例）。
pub fn engine_type_name(t : Int32) -> String {
  match t {
    0 => "RP"
    1 => "VIP/linecard"
    2 => "PFC/DFC"
    _ => "type\{t}"
  }
}

///|
/// v5 头转 JSON。
pub fn v5_header_json(d : V5Datagram) -> Json {
  {
    "version": d.version,
    "count": d.count,
    "sys_uptime_ms": d.sys_uptime_ms,
    "unix_secs": d.unix_secs,
    "unix_nsecs": d.unix_nsecs,
    "flow_sequence": d.flow_sequence,
    "engine_type": d.engine_type,
    "engine_id": d.engine_id,
    "sampling_mode": d.sampling_mode(),
    "sampling_interval": d.sampling_interval(),
  }
}

///|
/// 记录数组副本。
pub fn V5Datagram::records(self : V5Datagram) -> Array[FlowRecord] {
  let copy : Array[FlowRecord] = []
  for r in self.records {
    copy.push(r)
  }
  copy
}

///|
/// v5 数据报单行摘要。
pub fn v5_summary(d : V5Datagram) -> String {
  "v5: \{d.count} record(s), seq \{d.flow_sequence}, engine \{engine_type_name(d.engine_type)}/\{d.engine_id}, sampling \{d.sampling_mode_text()} x\{d.sampling_interval()}"
}
