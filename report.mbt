///|
/// 聚合条目：键与流量计数。计数在聚合过程中累加。
pub struct TopEntry {
  key : String
  mut packets : Int64
  mut octets : Int64
  mut flows : Int32
}

///|
/// 流量汇总。
pub struct TrafficSummary {
  flows : Int32
  packets : Int64
  octets : Int64
  first_ms : Int64
  last_ms : Int64
}

///|
/// 按自定义键函数聚合记录，按字节数降序、键升序排列（并列确定）。
pub fn aggregate_by(
  records : Array[FlowRecord],
  key_fn : (FlowRecord) -> String,
) -> Array[TopEntry] {
  let counters : Map[String, TopEntry] = Map([])
  for rec in records {
    let key = key_fn(rec)
    match counters.get(key) {
      Some(entry) => {
        entry.packets += rec.packets
        entry.octets += rec.octets
        entry.flows += 1
      }
      None =>
        counters[key] = {
          key,
          packets: rec.packets,
          octets: rec.octets,
          flows: 1,
        }
    }
  }
  let out : Array[TopEntry] = []
  for _key, entry in counters {
    out.push(entry)
  }
  out.sort_by(fn(a, b) {
    let by_octets = b.octets.compare(a.octets)
    if by_octets != 0 {
      by_octets
    } else {
      a.key.compare(b.key)
    }
  })
  out
}

///|
/// 取前 n 条（n 超出时返回全部）。
fn take_n(entries : Array[TopEntry], n : Int32) -> Array[TopEntry] {
  let out : Array[TopEntry] = []
  let limit = if n < entries.length() { n } else { entries.length() }
  for i in 0..<limit {
    out.push(entries[i])
  }
  out
}

///|
/// 按字节数的 Top-N，键为 `源:端口 -> 目的:端口`。
pub fn top_by_octets(records : Array[FlowRecord], n : Int32) -> Array[TopEntry] {
  take_n(
    aggregate_by(records, fn(rec) {
      "\{rec.src_addr}:\{rec.src_port} -> \{rec.dst_addr}:\{rec.dst_port}"
    }),
    n,
  )
}

///|
/// 按包数的 Top-N，键为 `源:端口 -> 目的:端口`。
pub fn top_by_packets(
  records : Array[FlowRecord],
  n : Int32,
) -> Array[TopEntry] {
  let all = aggregate_by(records, fn(rec) {
    "\{rec.src_addr}:\{rec.src_port} -> \{rec.dst_addr}:\{rec.dst_port}"
  })
  all.sort_by(fn(a, b) {
    let by_packets = b.packets.compare(a.packets)
    if by_packets != 0 {
      by_packets
    } else {
      a.key.compare(b.key)
    }
  })
  take_n(all, n)
}

///|
/// 发送端 Top-N：键为源地址。
pub fn top_talkers(records : Array[FlowRecord], n : Int32) -> Array[TopEntry] {
  take_n(aggregate_by(records, fn(rec) { rec.src_addr }), n)
}

///|
/// 接收端 Top-N：键为目的地址。
pub fn top_targets(records : Array[FlowRecord], n : Int32) -> Array[TopEntry] {
  take_n(aggregate_by(records, fn(rec) { rec.dst_addr }), n)
}

///|
/// 端口 Top-N：键为 `协议/目的端口`。
pub fn top_ports(records : Array[FlowRecord], n : Int32) -> Array[TopEntry] {
  take_n(
    aggregate_by(records, fn(rec) {
      "\{protocol_name(rec.protocol)}/\{rec.dst_port}"
    }),
    n,
  )
}

///|
/// 协议分布：键为协议名。
pub fn protocol_distribution(records : Array[FlowRecord]) -> Array[TopEntry] {
  aggregate_by(records, fn(rec) { protocol_name(rec.protocol) })
}

///|
/// 流量汇总。
pub fn summarize(records : Array[FlowRecord]) -> TrafficSummary {
  let mut packets = 0L
  let mut octets = 0L
  let mut first_ms = 0L
  let mut last_ms = 0L
  for rec in records {
    packets += rec.packets
    octets += rec.octets
    if first_ms == 0L || rec.first_ms < first_ms {
      first_ms = rec.first_ms
    }
    if rec.last_ms > last_ms {
      last_ms = rec.last_ms
    }
  }
  { flows: records.length(), packets, octets, first_ms, last_ms, }
}

///|
/// 时间桶聚合结果。
pub struct TimeBucket {
  start_ms : Int64
  mut flows : Int32
  mut packets : Int64
  mut octets : Int64
}

///|
/// 按流开始时刻把记录聚合进固定宽度的时间桶。桶宽为毫秒；
/// 桶按起始时刻升序排列。first_ms 为 0 的记录（无时间信息）
/// 单独落入 start_ms=0 的桶。
pub fn bucket_by_time(
  records : Array[FlowRecord],
  bucket_ms : Int64,
) -> Array[TimeBucket] {
  guard bucket_ms > 0 else { return [] }
  let buckets : Map[Int64, TimeBucket] = Map([])
  for rec in records {
    let start = rec.first_ms / bucket_ms * bucket_ms
    match buckets.get(start) {
      Some(b) => {
        b.flows += 1
        b.packets += rec.packets
        b.octets += rec.octets
      }
      None =>
        buckets[start] = {
          start_ms: start,
          flows: 1,
          packets: rec.packets,
          octets: rec.octets,
        }
    }
  }
  let out : Array[TimeBucket] = []
  for _start, b in buckets {
    out.push(b)
  }
  out.sort_by(fn(a, b) { a.start_ms.compare(b.start_ms) })
  out
}

///|
/// 时间桶数组转 JSON。
pub fn time_buckets_json(buckets : Array[TimeBucket]) -> Json {
  let arr : Array[Json] = []
  for b in buckets {
    arr.push({
      "start_ms": b.start_ms,
      "flows": b.flows,
      "packets": int64_json(b.packets),
      "octets": int64_json(b.octets),
    })
  }
  Json(arr)
}

///|
/// TCP 标志位累积值转字母文本（F/S/R/P/A/U/E/C）。
/// 未知位以十六进制后缀保留。
pub fn tcp_flags_text(flags : Int32) -> String {
  let buf = StringBuilder()
  let mut known = 0
  let letters = [
    (0x01, 'F'),
    (0x02, 'S'),
    (0x04, 'R'),
    (0x08, 'P'),
    (0x10, 'A'),
    (0x20, 'U'),
    (0x40, 'E'),
    (0x80, 'C'),
  ]
  for (bit, ch) in letters {
    if (flags & bit) != 0 {
      buf.write_char(ch)
      known = known | bit
    }
  }
  let rest = flags & (0xff ^ known)
  if rest != 0 {
    buf.write_string("+\{rest}")
  }
  let text = buf.to_string()
  if text.is_empty() {
    "none"
  } else {
    text
  }
}

///|
/// TCP 标志组合分布：键为字母文本（如 "SA"、"PA"）。
pub fn tcp_flag_distribution(records : Array[FlowRecord]) -> Array[TopEntry] {
  aggregate_by(records, fn(rec) { tcp_flags_text(rec.tcp_flags) })
}

///|
/// 流字节数直方图：按 `edges` 划界（升序），键为区间文本
/// 如 `<1k`、`1k-10k`、`>=10k`。`edges` 为空时返回空数组。
pub fn flow_size_histogram(
  records : Array[FlowRecord],
  edges : Array[Int64],
) -> Array[TopEntry] {
  let counters : Map[String, TopEntry] = Map([])
  for rec in records {
    let key = size_bucket_text(rec.octets, edges)
    match counters.get(key) {
      Some(e) => {
        e.packets += rec.packets
        e.octets += rec.octets
        e.flows += 1
      }
      None =>
        counters[key] = {
          key,
          packets: rec.packets,
          octets: rec.octets,
          flows: 1,
        }
    }
  }
  let out : Array[TopEntry] = []
  for _key, e in counters {
    out.push(e)
  }
  out.sort_by(fn(a, b) { a.key.compare(b.key) })
  out
}

///|
/// 按界标生成区间文本。
fn size_bucket_text(v : Int64, edges : Array[Int64]) -> String {
  for i in 0..<edges.length() {
    if v < edges[i] {
      let lo = if i == 0 { 0L } else { edges[i - 1] }
      return "\{lo}-\{edges[i] - 1L}"
    }
  }
  if edges.is_empty() {
    return "all"
  }
  ">=\{edges[edges.length() - 1]}"
}

///|
/// 入接口分布：键为接口编号。
pub fn interface_stats(records : Array[FlowRecord]) -> Array[TopEntry] {
  aggregate_by(records, fn(rec) { "if\{rec.input_if}" })
}

///|
/// 出接口分布：键为接口编号。
pub fn output_interface_stats(records : Array[FlowRecord]) -> Array[TopEntry] {
  aggregate_by(records, fn(rec) { "if\{rec.output_if}" })
}

///|
/// 会话矩阵：把双向流量归并为一个无向会话（地址对
/// 按字典序排列），键为 `地址A <-> 地址B`。
pub fn conversation_matrix(
  records : Array[FlowRecord],
  n : Int32,
) -> Array[TopEntry] {
  take_n(
    aggregate_by(records, fn(rec) {
      if rec.src_addr <= rec.dst_addr {
        "\{rec.src_addr} <-> \{rec.dst_addr}"
      } else {
        "\{rec.dst_addr} <-> \{rec.src_addr}"
      }
    }),
    n,
  )
}

///|
/// 流时长统计（毫秒）。duration = last_ms - first_ms，
/// 跨数据报合并后可能为 0（单报即完成）。
pub struct DurationStats {
  flows : Int32
  min_ms : Int64
  max_ms : Int64
  total_ms : Int64
}

///|
/// 记录时长统计。无记录时全部为 0。
pub fn duration_stats(records : Array[FlowRecord]) -> DurationStats {
  let mut min_ms = 0L
  let mut max_ms = 0L
  let mut total_ms = 0L
  for rec in records {
    let d = rec.last_ms - rec.first_ms
    if d < 0L {
      continue
    }
    total_ms += d
    if min_ms == 0L || d < min_ms {
      min_ms = d
    }
    if d > max_ms {
      max_ms = d
    }
  }
  { flows: records.length(), min_ms, max_ms, total_ms, }
}

///|
/// 平均流时长（毫秒）。无记录时为 0。
pub fn avg_duration_ms(records : Array[FlowRecord]) -> Int64 {
  let stats = duration_stats(records)
  if stats.flows == 0 {
    0L
  } else {
    stats.total_ms / stats.flows.to_int64()
  }
}

///|
/// 平均包长（字节/包）。包数为 0 时返回 0。
pub fn avg_packet_size(records : Array[FlowRecord]) -> Int64 {
  let mut octets = 0L
  let mut packets = 0L
  for rec in records {
    octets += rec.octets
    packets += rec.packets
  }
  if packets == 0L {
    0L
  } else {
    octets / packets
  }
}

///|
/// 时长统计转 JSON。
pub fn duration_stats_json(s : DurationStats) -> Json {
  {
    "flows": s.flows,
    "min_ms": s.min_ms,
    "max_ms": s.max_ms,
    "total_ms": s.total_ms,
    "avg_ms": if s.flows == 0 {
      int64_json(0L)
    } else {
      int64_json(s.total_ms / s.flows.to_int64())
    },
  }
}

///|
/// 完整报告 JSON：汇总、各 Top-N、时间桶、直方图与协议分布，
/// 供 CLI 与调用方一次取得全部聚合结果。
pub fn full_report_json(
  records : Array[FlowRecord],
  top_n : Int32,
  bucket_ms : Int64,
) -> Json {
  let summary = summarize(records)
  let edges = [100L, 1000L, 10000L, 100000L]
  {
    "summary": summary_json(summary),
    "duration": duration_stats_json(duration_stats(records)),
    "avg_packet_size": avg_packet_size(records),
    "top_by_octets": top_json(top_by_octets(records, top_n)),
    "top_by_packets": top_json(top_by_packets(records, top_n)),
    "top_talkers": top_json(top_talkers(records, top_n)),
    "top_targets": top_json(top_targets(records, top_n)),
    "top_ports": top_json(top_ports(records, top_n)),
    "protocols": top_json(protocol_distribution(records)),
    "tcp_flags": top_json(tcp_flag_distribution(records)),
    "conversations": top_json(conversation_matrix(records, top_n)),
    "time_buckets": time_buckets_json(bucket_by_time(records, bucket_ms)),
    "size_histogram": top_json(flow_size_histogram(records, edges)),
  }
}

///|
/// 聚合条目转 JSON。
pub fn top_json(entries : Array[TopEntry]) -> Json {
  let arr : Array[Json] = []
  for e in entries {
    arr.push({
      "key": e.key,
      "packets": int64_json(e.packets),
      "octets": int64_json(e.octets),
      "flows": e.flows,
    })
  }
  Json(arr)
}
