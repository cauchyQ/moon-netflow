///|
/// 线性同余伪随机数发生器。种子固定则序列固定，保证场景可复现。
pub struct Lcg {
  mut state : Int64
}

///|
pub fn Lcg::new(seed : Int64) -> Lcg {
  { state: seed, }
}

///|
/// 下一个 [0, 2^63) 的伪随机数。
pub fn Lcg::next(self : Lcg) -> Int64 {
  self.state = (self.state * 6364136223846793005L + 1442695040888963407L) &
    0x7fffffffffffffffL
  self.state
}

///|
/// 下一个 [0, n) 的伪随机整数。
pub fn Lcg::next_int(self : Lcg, n : Int64) -> Int64 {
  self.next() % n
}

///|
/// 从表中伪随机取一个元素。
pub fn[T] Lcg::pick(self : Lcg, items : Array[T]) -> T {
  items[Int64::to_int(self.next_int(items.length().to_int64()))]
}

///|
/// 场景：一组有名字的数据报。
pub struct Scenario {
  name : String
  datagrams : Array[Bytes]
}

///|
/// 常用租户地址池。
pub fn address_pool() -> Array[String] {
  [
    "10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.1.10", "10.0.1.20", "192.168.1.50",
    "192.168.1.51", "172.16.0.8",
  ]
}

///|
/// 生成一条 v9 记录行（标准模板的 9 个字段）。
fn make_row(
  src : String,
  dst : String,
  protocol : Int32,
  src_port : Int32,
  dst_port : Int32,
  octets : Int64,
  packets : Int64,
  first_ms : Int64,
  last_ms : Int64,
) -> Bytes raise NetflowError {
  let values : Map[Int32, Bytes] = {
    1: value_u32(octets),
    2: value_u32(packets),
    4: value_u8(protocol),
    7: value_u16(src_port),
    11: value_u16(dst_port),
    8: value_ipv4(src),
    12: value_ipv4(dst),
    22: value_u32(first_ms),
    21: value_u32(last_ms),
  }
  encode_v9_row(standard_template(256), values)
}

///|
/// 把记录行切分成多个数据报：模板前置，数据流集随后。
fn pack_datagrams(
  name : String,
  rows : Array[Bytes],
  template : Bytes,
  rows_per_datagram : Int32,
  sequence_start : Int64,
  before_each : Array[Bytes],
) -> Scenario {
  let datagrams : Array[Bytes] = []
  let mut seq = sequence_start
  let mut i = 0
  while i < rows.length() {
    let parts : Array[Bytes] = []
    if datagrams.is_empty() {
      parts.push(template)
    }
    for extra in before_each {
      parts.push(extra)
    }
    let count = if rows.length() - i < rows_per_datagram {
      rows.length() - i
    } else {
      rows_per_datagram
    }
    let chunk : Array[Bytes] = []
    for j in 0..<count {
      chunk.push(rows[i + j])
    }
    parts.push(encode_v9_data_flowset(256, chunk))
    datagrams.push(
      concat([
        encode_v9_header(
          parts.length(),
          1000L + seq,
          1734931216L + seq,
          seq,
          1L,
        ),
        concat(parts),
      ]),
    )
    seq += 1
    i += count
  }
  { name, datagrams, }
}

///|
/// 稳定流量：均匀低流量，模板只发一次。
pub fn stable_v9(seed : Int64, records : Int32) -> Scenario raise NetflowError {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let rows : Array[Bytes] = []
  for i in 0..<records {
    let src = lcg.pick(pool)
    let dst = lcg.pick(pool)
    rows.push(
      make_row(
        src,
        dst,
        lcg.pick([6, 17]),
        1000 + Int64::to_int(lcg.next_int(60000)),
        Int64::to_int(lcg.next_int(60000)) + 1,
        lcg.next_int(100000) + 100,
        lcg.next_int(200) + 1,
        i.to_int64() * 10L,
        i.to_int64() * 10L + 8L,
      ),
    )
  }
  pack_datagrams(
    "stable-v9",
    rows,
    encode_v9_template_flowset([standard_template(256)]),
    20,
    1L,
    [],
  )
}

///|
/// 采样导出：模板 + 采样选项模板与选项数据。
pub fn sampled_v9(
  seed : Int64,
  records : Int32,
  interval : Int64,
) -> Scenario raise NetflowError {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let rows : Array[Bytes] = []
  for i in 0..<records {
    let src = lcg.pick(pool)
    let dst = lcg.pick(pool)
    rows.push(
      make_row(
        src,
        dst,
        6,
        1000 + Int64::to_int(lcg.next_int(60000)),
        443,
        lcg.next_int(50000) + 100,
        lcg.next_int(100) + 1,
        i.to_int64() * 10L,
        i.to_int64() * 10L + 8L,
      ),
    )
  }
  let templates = encode_v9_template_flowset([standard_template(256)])
  let options = encode_v9_options_template_flowset(
    sampling_options_template(257),
  )
  let options_data = encode_v9_options_data_flowset(257, [
    sampling_options_row(7, interval, 2),
  ])
  let scenario = pack_datagrams("sampled-v9", rows, templates, 20, 1L, [])
  // 在第二个数据报前插入选项模板与选项数据（2 个流集）
  if scenario.datagrams.length() > 0 {
    let header = encode_v9_header(2, 1000L, 1734931216L, 999L, 1L)
    let extra = concat([header, options, options_data])
    scenario.datagrams.insert(1, extra)
  }
  scenario
}

///|
/// 模板重传：每个数据报前都带模板（合规但冗余）。
pub fn template_retransmit_v9(
  seed : Int64,
  records : Int32,
) -> Scenario raise NetflowError {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let rows : Array[Bytes] = []
  for i in 0..<records {
    rows.push(
      make_row(
        lcg.pick(pool),
        lcg.pick(pool),
        17,
        Int64::to_int(lcg.next_int(60000)) + 1,
        53,
        lcg.next_int(5000) + 1,
        lcg.next_int(50) + 1,
        i.to_int64() * 10L,
        i.to_int64() * 10L + 5L,
      ),
    )
  }
  let template = encode_v9_template_flowset([standard_template(256)])
  pack_datagrams("template-retransmit-v9", rows, template, 10, 1L, [template])
}

///|
/// 模板重定义：中途用同 id 换一个字段数不同的模板。
pub fn template_change_v9(
  seed : Int64,
  records : Int32,
) -> Scenario raise NetflowError {
  let base = stable_v9(seed, records)
  let new_template = {
    template_id: 256,
    scope_len: 0,
    fields: [
      { field_type: 1, length: 4, enterprise: 0L, },
      { field_type: 2, length: 4, enterprise: 0L, },
      { field_type: 8, length: 4, enterprise: 0L, },
      { field_type: 12, length: 4, enterprise: 0L, },
    ],
  }
  let redefined = encode_v9_template_flowset([new_template])
  let header = encode_v9_header(1, 1000L, 1734931216L, 500L, 1L)
  base.datagrams.insert(
    base.datagrams.length() / 2,
    concat([header, redefined]),
  )
  { name: "template-change-v9", datagrams: base.datagrams, }
}

///|
/// 乱序：数据流先于模板到达（触发 MissingTemplate 事件）。
pub fn reorder_v9(seed : Int64, records : Int32) -> Scenario raise NetflowError {
  let base = stable_v9(seed, records)
  let datagrams : Array[Bytes] = []
  // 把第一个数据报挪到最后
  if base.datagrams.length() >= 2 {
    for i in 1..<base.datagrams.length() {
      datagrams.push(base.datagrams[i])
    }
    datagrams.push(base.datagrams[0])
  }
  { name: "reorder-v9", datagrams, }
}

///|
/// 突增：前 2/3 低流量，后 1/3 字节量放大（DDoS 型形状）。
pub fn surge_v9(seed : Int64, records : Int32) -> Scenario raise NetflowError {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let rows : Array[Bytes] = []
  let cut = records * 2 / 3
  for i in 0..<records {
    let octets = if i < cut {
      lcg.next_int(2000) + 10
    } else {
      lcg.next_int(900000) + 100000
    }
    rows.push(
      make_row(
        lcg.pick(pool),
        lcg.pick(pool),
        17,
        Int64::to_int(lcg.next_int(60000)) + 1,
        53,
        octets,
        lcg.next_int(20) + 1,
        i.to_int64() * 10L,
        i.to_int64() * 10L + 9L,
      ),
    )
  }
  pack_datagrams(
    "surge-v9",
    rows,
    encode_v9_template_flowset([standard_template(256)]),
    20,
    1L,
    [],
  )
}

///|
/// v5 稳定流量（每数据报最多 30 条记录）。
pub fn stable_v5(seed : Int64, records : Int32) -> Scenario {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let datagrams : Array[Bytes] = []
  let mut i = 0
  let mut seq = 1L
  while i < records {
    let count = if records - i > 30 { 30 } else { records - i }
    let d : V5Datagram = {
      version: 5,
      count,
      sys_uptime_ms: 1000L + i.to_int64(),
      unix_secs: 1734931216L,
      unix_nsecs: 0L,
      flow_sequence: seq,
      engine_type: 0,
      engine_id: 0,
      sampling_raw: 0,
      records: [],
    }
    for _ in 0..<count {
      let rec = FlowRecord::empty()
      rec.src_addr = lcg.pick(pool)
      rec.dst_addr = lcg.pick(pool)
      rec.protocol = lcg.pick([6, 17])
      rec.src_port = Int64::to_int(lcg.next_int(60000)) + 1
      rec.dst_port = Int64::to_int(lcg.next_int(60000)) + 1
      rec.packets = lcg.next_int(50) + 1
      rec.octets = lcg.next_int(20000) + 1
      rec.first_ms = i.to_int64() * 10L
      rec.last_ms = i.to_int64() * 10L + 5L
      d.records.push(rec)
      i += 1
    }
    datagrams.push(encode_v5(d))
    seq += 1
  }
  { name: "stable-v5", datagrams, }
}

///|
/// v5 与 v9 交错。
pub fn mixed_versions(
  seed : Int64,
  records : Int32,
) -> Scenario raise NetflowError {
  let v5 = stable_v5(seed, records / 2)
  let v9 = stable_v9(seed + 1, records - records / 2)
  let datagrams : Array[Bytes] = []
  let mut i = 0
  let mut j = 0
  while i < v5.datagrams.length() || j < v9.datagrams.length() {
    if i < v5.datagrams.length() {
      datagrams.push(v5.datagrams[i])
      i += 1
    }
    if j < v9.datagrams.length() {
      datagrams.push(v9.datagrams[j])
      j += 1
    }
  }
  { name: "mixed-versions", datagrams, }
}

///|
/// 全部场景（按固定种子）。
pub fn all_scenarios(seed : Int64) -> Array[Scenario] raise NetflowError {
  [
    stable_v9(seed, 200),
    sampled_v9(seed, 200, 100L),
    template_retransmit_v9(seed, 200),
    template_change_v9(seed, 200),
    reorder_v9(seed, 200),
    surge_v9(seed, 200),
    stable_v5(seed, 200),
    mixed_versions(seed, 200),
  ]
}

///|
/// ICMP 突发：后 1/3 流量突增，模拟 ICMP 泛洪样式。
pub fn icmp_flood_v9(
  seed : Int64,
  records : Int32,
) -> Scenario raise NetflowError {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let rows : Array[Bytes] = []
  for i in 0..<records {
    let flood = i >= records * 2 / 3
    let octets = if flood {
      lcg.next_int(1400) + 100
    } else {
      lcg.next_int(100) + 28
    }
    rows.push(
      make_row(
        lcg.pick(pool),
        lcg.pick(pool),
        1,
        0,
        0,
        octets,
        1L,
        i.to_int64() * 5L,
        i.to_int64() * 5L + 3L,
      ),
    )
  }
  pack_datagrams(
    "icmp-flood-v9",
    rows,
    encode_v9_template_flowset([standard_template(256)]),
    20,
    1L,
    [],
  )
}

///|
/// IPv6 流量：独立 IPv6 模板（地址对 + 下一跳），数据全走 IPv6 字段。
pub fn ipv6_v9(seed : Int64, records : Int32) -> Scenario raise NetflowError {
  let lcg = Lcg::new(seed)
  let v6pool = [
    "2001:db8::1", "2001:db8::2", "2001:db8::a", "2001:db8::b", "fd00::1", "fd00::2",
  ]
  let rows : Array[Bytes] = []
  for i in 0..<records {
    let values : Map[Int32, Bytes] = {
      1: value_u32(lcg.next_int(50000) + 100),
      2: value_u32(lcg.next_int(200) + 1),
      4: value_u8(lcg.pick([6, 17])),
      7: value_u16(1000 + Int64::to_int(lcg.next_int(60000))),
      11: value_u16(443),
      27: value_ipv6(lcg.pick(v6pool)),
      28: value_ipv6(lcg.pick(v6pool)),
      62: value_ipv6("2001:db8::ff"),
      22: value_u32(i.to_int64() * 10L),
      21: value_u32(i.to_int64() * 10L + 8L),
    }
    rows.push(encode_v9_row(ipv6_template(256), values))
  }
  pack_datagrams(
    "ipv6-v9",
    rows,
    encode_v9_template_flowset([ipv6_template(256)]),
    20,
    1L,
    [],
  )
}

///|
/// Cisco 企业字段流量：模板带企业字段 96（APPLICATION_NAME_C9）。
pub fn enterprise_v9(
  seed : Int64,
  records : Int32,
) -> Scenario raise NetflowError {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let apps = ["https", "dns", "smtp", "ntp", "ssh"]
  let rows : Array[Bytes] = []
  for _ in 0..<records {
    let values : Map[Int32, Bytes] = {
      1: value_u32(lcg.next_int(20000) + 100),
      2: value_u32(lcg.next_int(50) + 1),
      8: value_ipv4(lcg.pick(pool)),
      12: value_ipv4(lcg.pick(pool)),
      96: value_str(lcg.pick(apps), 16),
    }
    rows.push(encode_v9_row(enterprise_template(256), values))
  }
  pack_datagrams(
    "enterprise-v9",
    rows,
    encode_v9_template_flowset([enterprise_template(256)]),
    20,
    1L,
    [],
  )
}

///|
/// v5 采样导出：sampling 模式 2（按包采样），间隔 100；
/// 每数据报最多 30 条记录。
pub fn v5_sampled(seed : Int64, records : Int32) -> Scenario {
  let lcg = Lcg::new(seed)
  let pool = address_pool()
  let datagrams : Array[Bytes] = []
  let mut made = 0
  let mut seq = 1L
  while made < records {
    let count = if records - made > 30 { 30 } else { records - made }
    let recs : Array[FlowRecord] = []
    for i in 0..<count {
      let r = FlowRecord::empty()
      r.src_addr = lcg.pick(pool)
      r.dst_addr = lcg.pick(pool)
      r.next_hop = "10.0.0.254"
      r.input_if = Int64::to_int(lcg.next_int(10))
      r.output_if = Int64::to_int(lcg.next_int(10))
      r.packets = lcg.next_int(100) + 1
      r.octets = lcg.next_int(8000) + 100
      r.first_ms = (made + i).to_int64() * 10L
      r.last_ms = (made + i).to_int64() * 10L + 5L
      r.src_port = 1000 + Int64::to_int(lcg.next_int(60000))
      r.dst_port = 53
      r.tcp_flags = 0
      r.protocol = 17
      r.tos = 0
      r.src_as = 64512
      r.dst_as = 64513
      r.src_mask = 24
      r.dst_mask = 0
      recs.push(r)
    }
    datagrams.push(
      encode_v5({
        version: 5,
        count: recs.length(),
        sys_uptime_ms: 60000L + seq,
        unix_secs: 1734931216L + seq,
        unix_nsecs: 0L,
        flow_sequence: seq,
        engine_type: 0,
        engine_id: 1,
        sampling_raw: (100 << 2) | 2,
        records: recs,
      }),
    )
    made += count
    seq += 1
  }
  { name: "v5-sampled", datagrams, }
}

///|
/// 序号缺口：把后半段数据报的序号 +10（模拟丢包），
/// 回放时统计中应报出序号缺口。
pub fn sequence_gap_v9(
  seed : Int64,
  records : Int32,
) -> Scenario raise NetflowError {
  let base = stable_v9(seed, records)
  let datagrams : Array[Bytes] = []
  for i in 0..<base.datagrams.length() {
    let d = base.datagrams[i]
    let frames = decode_v9_frames(d) catch {
      _ => {
        datagrams.push(d)
        continue
      }
    }
    let header = frames.header
    let shifted = if i >= base.datagrams.length() / 2 {
      {
        version: header.version,
        count: header.count,
        sys_uptime_ms: header.sys_uptime_ms,
        unix_secs: header.unix_secs,
        sequence: header.sequence + 10L,
        source_id: header.source_id,
      }
    } else {
      header
    }
    datagrams.push(encode_v9_datagram(shifted, frames.flowsets))
  }
  { name: "sequence-gap-v9", datagrams, }
}
