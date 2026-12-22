///|
/// 流过滤器：按地址前缀、端口区间、协议与计数下限筛选流记录。
/// 用于报告前过滤、告警阈值检查与离线查询。
///
/// 所有条件为空/零值时视为不设限；多个条件同时满足才匹配。

///|
pub struct FlowFilter {
  /// 源地址前缀（IPv4 "a.b.c.d/n" 或 IPv6 "2001:db8::/32"）；空串不限。
  mut src_prefix : String
  /// 目的地址前缀；空串不限。
  mut dst_prefix : String
  /// 允许的协议号；空数组不限。
  protocols : Array[Int32]
  /// 源端口区间 [min, max]；min=0 且 max=0 时不限。
  mut src_port_min : Int32
  mut src_port_max : Int32
  /// 目的端口区间 [min, max]；min=0 且 max=0 时不限。
  mut dst_port_min : Int32
  mut dst_port_max : Int32
  /// 字节数下限；0 不限。
  mut min_octets : Int64
  /// 包数下限；0 不限。
  mut min_packets : Int64
  /// TCP 标志位必须包含的位（0 不限）。
  mut tcp_flags_any : Int32
}

///|
pub fn FlowFilter::new() -> FlowFilter {
  {
    src_prefix: "",
    dst_prefix: "",
    protocols: [],
    src_port_min: 0,
    src_port_max: 0,
    dst_port_min: 0,
    dst_port_max: 0,
    min_octets: 0L,
    min_packets: 0L,
    tcp_flags_any: 0,
  }
}

///|
/// 设置源地址前缀。
pub fn FlowFilter::src(self : FlowFilter, prefix : String) -> FlowFilter {
  let f = self
  f.src_prefix = prefix
  f
}

///|
/// 设置目的地址前缀。
pub fn FlowFilter::dst(self : FlowFilter, prefix : String) -> FlowFilter {
  let f = self
  f.dst_prefix = prefix
  f
}

///|
/// 追加一个允许的协议号。
pub fn FlowFilter::protocol(self : FlowFilter, proto : Int32) -> FlowFilter {
  let f = self
  f.protocols.push(proto)
  f
}

///|
/// 设置源端口区间。
pub fn FlowFilter::src_ports(
  self : FlowFilter,
  min : Int32,
  max : Int32,
) -> FlowFilter {
  let f = self
  f.src_port_min = min
  f.src_port_max = max
  f
}

///|
/// 设置目的端口区间。
pub fn FlowFilter::dst_ports(
  self : FlowFilter,
  min : Int32,
  max : Int32,
) -> FlowFilter {
  let f = self
  f.dst_port_min = min
  f.dst_port_max = max
  f
}

///|
/// 设置字节数下限。
pub fn FlowFilter::min_octets(self : FlowFilter, v : Int64) -> FlowFilter {
  let f = self
  f.min_octets = v
  f
}

///|
/// 设置包数下限。
pub fn FlowFilter::min_packets(self : FlowFilter, v : Int64) -> FlowFilter {
  let f = self
  f.min_packets = v
  f
}

///|
/// 设置必须包含的 TCP 标志位。
pub fn FlowFilter::tcp_flags(self : FlowFilter, bits : Int32) -> FlowFilter {
  let f = self
  f.tcp_flags_any = bits
  f
}

///|
/// 记录是否满足全部条件。
pub fn FlowFilter::matches(self : FlowFilter, rec : FlowRecord) -> Bool {
  if !self.src_prefix.is_empty() &&
    !prefix_matches(rec.src_addr, self.src_prefix) {
    return false
  }
  if !self.dst_prefix.is_empty() &&
    !prefix_matches(rec.dst_addr, self.dst_prefix) {
    return false
  }
  if !self.protocols.is_empty() && !self.protocols.contains(rec.protocol) {
    return false
  }
  if (self.src_port_min != 0 || self.src_port_max != 0) &&
    (rec.src_port < self.src_port_min || rec.src_port > self.src_port_max) {
    return false
  }
  if (self.dst_port_min != 0 || self.dst_port_max != 0) &&
    (rec.dst_port < self.dst_port_min || rec.dst_port > self.dst_port_max) {
    return false
  }
  if self.min_octets > 0L && rec.octets < self.min_octets {
    return false
  }
  if self.min_packets > 0L && rec.packets < self.min_packets {
    return false
  }
  if self.tcp_flags_any != 0 && (rec.tcp_flags & self.tcp_flags_any) == 0 {
    return false
  }
  true
}

///|
/// 地址是否落在前缀内。IPv4 与 IPv6 均支持；前缀为空串时恒真。
pub fn prefix_matches(addr : String, prefix : String) -> Bool {
  if prefix.is_empty() {
    return true
  }
  let (net, len) = match prefix.split_once("/") {
    Some((n, l)) => {
      let bits : Int32 = @string.from_str(l) catch { _ => return false }
      (n.to_owned(), bits)
    }
    None => (prefix, 0)
  }
  if addr.contains(":") || net.contains(":") {
    ipv6_prefix_matches(addr, net, len)
  } else {
    ipv4_prefix_matches(addr, net, len)
  }
}

///|
/// IPv4 前缀匹配：地址与前缀均转 u32 后按位比较。
fn ipv4_prefix_matches(addr : String, net : String, len : Int32) -> Bool {
  guard len >= 0 && len <= 32 else { return false }
  let a = parse_ipv4(addr)
  let n = parse_ipv4(net)
  let mask = if len == 0 {
    0L
  } else {
    (0xffffffffL << (32 - len)) & 0xffffffffL
  }
  (a & mask) == (n & mask)
}

///|
/// IPv6 前缀匹配：解析为 8 个 16 位组后逐位比较。
fn ipv6_prefix_matches(addr : String, net : String, len : Int32) -> Bool {
  guard len >= 0 && len <= 128 else { return false }
  let ag = parse_ipv6(addr)
  let ng = parse_ipv6(net)
  guard ag.length() == 8 && ng.length() == 8 else { return false }
  let mut bits = len
  for i in 0..<8 {
    if bits <= 0 {
      return true
    }
    let keep = if bits >= 16 { 16 } else { bits }
    let mask = if keep == 16 { 0xffff } else { 0xffff << (16 - keep) }
    if (ag[i] & mask) != (ng[i] & mask) {
      return false
    }
    bits -= keep
  }
  true
}

///|
/// 过滤记录数组，保留全部满足条件的记录。
pub fn filter_records(
  records : Array[FlowRecord],
  filter : FlowFilter,
) -> Array[FlowRecord] {
  let out : Array[FlowRecord] = []
  for r in records {
    if filter.matches(r) {
      out.push(r)
    }
  }
  out
}

///|
/// 过滤器转 JSON（供 CLI 与诊断）。
pub fn FlowFilter::json(self : FlowFilter) -> Json {
  {
    "src_prefix": self.src_prefix,
    "dst_prefix": self.dst_prefix,
    "protocols": Json(self.protocols),
    "src_port": [self.src_port_min, self.src_port_max],
    "dst_port": [self.dst_port_min, self.dst_port_max],
    "min_octets": self.min_octets,
    "min_packets": self.min_packets,
    "tcp_flags_any": self.tcp_flags_any,
  }
}
