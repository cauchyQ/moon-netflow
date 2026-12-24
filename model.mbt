///|
/// NetFlow 数据报版本。
pub enum Version {
  V5
  V9
}

///|
/// NetFlow 解析错误。所有构造函数带诊断信息，供采集器分类统计。
#derive(Debug)
pub suberror NetflowError {
  /// 数据不足：需要 more 字节，实际只有 have。
  Truncated(Int32, Int32)
  /// 数据报版本不是本解码器支持的版本。
  BadVersion(Int32)
  /// v5 记录数非法（大于 30）或 v9 流集计数非法。
  BadCount(Int32)
  /// 数据报实际长度与协议声明长度不符。
  BadLength(Int32, Int32)
  /// 同一 template id 在未过期时被重新定义。
  DuplicateTemplate(Int32)
  /// 模板字段数超过上限。
  FieldCountTooMany(Int32)
  /// 流集长度非法（小于头或超出数据报）。
  BadFlowSetLength(Int32, Int32)
  /// 字段类型已知但长度与字典声明不符。
  BadFieldLength(Int32, Int32)
  /// 选项模板的 scope 字段长度与声明不符。
  BadScopeLength(Int32, Int32)
}

///|
/// 一条流记录。字段取 NetFlow v5/v9 的交集；v9 扩展字段以
/// 原始字节存放在 `extra` 中，键为字段类型码。
pub struct FlowRecord {
  mut src_addr : String
  mut dst_addr : String
  mut next_hop : String
  mut input_if : Int32
  mut output_if : Int32
  mut packets : Int64
  mut octets : Int64
  mut first_ms : Int64
  mut last_ms : Int64
  mut src_port : Int32
  mut dst_port : Int32
  mut tcp_flags : Int32
  mut protocol : Int32
  mut tos : Int32
  mut src_as : Int32
  mut dst_as : Int32
  mut src_mask : Int32
  mut dst_mask : Int32
  extra : Map[Int32, Bytes]
}

///|
/// 零值流记录。
pub fn FlowRecord::empty() -> FlowRecord {
  {
    src_addr: "0.0.0.0",
    dst_addr: "0.0.0.0",
    next_hop: "0.0.0.0",
    input_if: 0,
    output_if: 0,
    packets: 0L,
    octets: 0L,
    first_ms: 0L,
    last_ms: 0L,
    src_port: 0,
    dst_port: 0,
    tcp_flags: 0,
    protocol: 0,
    tos: 0,
    src_as: 0,
    dst_as: 0,
    src_mask: 0,
    dst_mask: 0,
    extra: Map([]),
  }
}

///|
/// 0-65535 转小写十六进制文本（IPv6 组）。
fn hex4(v : Int32) -> String {
  let buf = StringBuilder()
  let mut started = false
  for d in [v / 4096 % 16, v / 256 % 16, v / 16 % 16, v % 16] {
    if d != 0 || started {
      started = true
      buf.write_char(
        if d < 10 {
          Int32::unsafe_to_char(Char::to_int('0') + d)
        } else {
          Int32::unsafe_to_char(Char::to_int('a') + d - 10)
        },
      )
    }
  }
  if !started {
    buf.write_char('0')
  }
  buf.to_string()
}

///|
/// u32 网络地址转点分十进制 IPv4 文本。
pub fn format_ipv4(addr : Int64) -> String {
  "\{(addr >> 24) & 0xff}.\{(addr >> 16) & 0xff}.\{(addr >> 8) & 0xff}.\{addr & 0xff}"
}

///|
/// 16 字节 IPv6 地址转 RFC 5952 压缩文本。全零返回 `::`。
pub fn format_ipv6(addr : Bytes) -> String raise NetflowError {
  guard addr.length() == 16 else {
    raise NetflowError::BadFieldLength(16, addr.length())
  }
  let groups = FixedArray::makei(8, fn(i) {
    addr[i * 2].to_int() * 256 + addr[i * 2 + 1].to_int()
  })
  // 找最长连续零段
  let mut best_start = -1
  let mut best_len = 0
  let mut cur_start = -1
  let mut cur_len = 0
  for i in 0..<8 {
    if groups[i] == 0 {
      if cur_start < 0 {
        cur_start = i
      }
      cur_len += 1
      if cur_len > best_len {
        best_len = cur_len
        best_start = cur_start
      }
    } else {
      cur_start = -1
      cur_len = 0
    }
  }
  if best_len < 2 {
    let parts : Array[String] = []
    for i in 0..<8 {
      parts.push(hex4(groups[i]))
    }
    return parts.join(":")
  }
  let buf = StringBuilder()
  for i in 0..<best_start {
    if i > 0 {
      buf.write_char(':')
    }
    buf.write_string(hex4(groups[i]))
  }
  buf.write_string("::")
  let mut first_trailing = true
  for i in (best_start + best_len)..<8 {
    if !first_trailing {
      buf.write_char(':')
    }
    first_trailing = false
    buf.write_string(hex4(groups[i]))
  }
  buf.to_string()
}

///|
/// 6 字节 MAC 地址转 `xx:xx:xx:xx:xx:xx` 文本。
pub fn format_mac(addr : Bytes) -> String raise NetflowError {
  guard addr.length() == 6 else {
    raise NetflowError::BadFieldLength(6, addr.length())
  }
  let parts : Array[String] = []
  for b in addr {
    let v = Byte::to_int(b)
    parts.push(if v >= 16 { hex4(v) } else { "0\{hex4(v)}" })
  }
  parts.join(":")
}

///|
/// 点分十进制 IPv4 文本转 u32（编码器用）。非法文本返回 0。
pub fn parse_ipv4(text : String) -> Int64 {
  let parts : Array[Int64] = []
  for seg in text.split(".") {
    let n : Int32 = @string.from_str(seg) catch { _ => return 0L }
    guard n >= 0 && n <= 255 else { return 0L }
    parts.push(n.to_int64())
  }
  guard parts.length() == 4 else { return 0L }
  parts[0] * 16777216L + parts[1] * 65536L + parts[2] * 256L + parts[3]
}

///|
/// 协议号常用名称。未知协议返回十进制文本。
pub fn protocol_name(protocol : Int32) -> String {
  match protocol {
    0 => "HOPOPT"
    1 => "ICMP"
    2 => "IGMP"
    3 => "GGP"
    4 => "IPv4-encap"
    6 => "TCP"
    8 => "EGP"
    9 => "IGP"
    17 => "UDP"
    20 => "HMP"
    27 => "RDP"
    41 => "IPv6"
    43 => "IPv6-route"
    44 => "IPv6-frag"
    47 => "GRE"
    50 => "ESP"
    51 => "AH"
    58 => "ICMPv6"
    59 => "IPv6-none"
    60 => "IPv6-dstopts"
    88 => "EIGRP"
    89 => "OSPF"
    103 => "PIM"
    112 => "VRRP"
    115 => "L2TP"
    132 => "SCTP"
    136 => "UDPLite"
    _ => protocol.to_string()
  }
}

///|
/// 流的五元组键：协议/源地址:源端口 -> 目的地址:目的端口。
pub fn FlowRecord::flow_key(self : FlowRecord) -> String {
  "\{protocol_name(self.protocol)}/\{self.src_addr}:\{self.src_port}->\{self.dst_addr}:\{self.dst_port}"
}

///|
/// 无向会话键（地址对按字典序，双向流量归并同键）。
pub fn FlowRecord::conversation_key(self : FlowRecord) -> String {
  if self.src_addr <= self.dst_addr {
    "\{self.src_addr}<->\{self.dst_addr}"
  } else {
    "\{self.dst_addr}<->\{self.src_addr}"
  }
}

///|
/// 流时长（毫秒）。last_ms < first_ms（跨重启样本）时返回 0。
pub fn FlowRecord::duration_ms(self : FlowRecord) -> Int64 {
  let d = self.last_ms - self.first_ms
  if d < 0L {
    0L
  } else {
    d
  }
}

///|
/// 平均速率（字节/秒）。时长或字节为 0 时返回 0.0。
pub fn FlowRecord::bytes_per_second(self : FlowRecord) -> Double {
  let d = self.duration_ms()
  if d == 0L {
    return 0.0
  }
  self.octets.to_double() * 1000.0 / d.to_double()
}

///|
/// 平均包速率（包/秒）。时长为 0 时返回 0.0。
pub fn FlowRecord::packets_per_second(self : FlowRecord) -> Double {
  let d = self.duration_ms()
  if d == 0L {
    return 0.0
  }
  self.packets.to_double() * 1000.0 / d.to_double()
}

///|
/// 地址族：地址文本含冒号视为 IPv6，否则 IPv4。
pub fn FlowRecord::address_family(self : FlowRecord) -> Int32 {
  if self.src_addr.contains(":") {
    6
  } else {
    4
  }
}

///|
/// 记录是否为 IPv6 流。
pub fn FlowRecord::is_ipv6(self : FlowRecord) -> Bool {
  self.address_family() == 6
}

///|
/// 记录的额外字段（v9 扩展字段原始字节，键为类型码）。
pub fn FlowRecord::extra_fields(self : FlowRecord) -> Map[Int32, Bytes] {
  let copy : Map[Int32, Bytes] = Map([])
  for k, v in self.extra {
    copy[k] = v
  }
  copy
}

///|
/// 按采样间隔原地还原本条记录的包数与字节数（interval <= 1 时不变）。
/// 导出端按间隔 interval 采样时，真实流量 ≈ 观测值 × interval。
pub fn FlowRecord::scale_by_sampling(
  self : FlowRecord,
  interval : Int64,
) -> Unit {
  if interval > 1L {
    self.packets = self.packets * interval
    self.octets = self.octets * interval
  }
}
