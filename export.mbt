///|
/// Int64 以保持整数拼写的 JSON 数字输出。
pub fn int64_json(v : Int64) -> Json {
  Json::number(v.to_double(), repr=v.to_string())
}

///|
/// 流记录转 JSON。
pub fn record_json(r : FlowRecord) -> Json {
  {
    "src_addr": r.src_addr,
    "dst_addr": r.dst_addr,
    "next_hop": r.next_hop,
    "input_if": r.input_if,
    "output_if": r.output_if,
    "packets": int64_json(r.packets),
    "octets": int64_json(r.octets),
    "first_ms": int64_json(r.first_ms),
    "last_ms": int64_json(r.last_ms),
    "src_port": r.src_port,
    "dst_port": r.dst_port,
    "tcp_flags": r.tcp_flags,
    "protocol": r.protocol,
    "tos": r.tos,
    "src_as": r.src_as,
    "dst_as": r.dst_as,
    "src_mask": r.src_mask,
    "dst_mask": r.dst_mask,
  }
}

///|
/// 记录数组转 JSON 行文本。
pub fn records_json_lines(records : Array[FlowRecord]) -> String {
  let buf = StringBuilder()
  for r in records {
    buf.write_string(record_json(r).stringify())
    buf.write_char('\n')
  }
  buf.to_string()
}

///|
/// CSV 表头。
const CSV_HEADER : String = "src_addr,dst_addr,next_hop,input_if,output_if,packets,octets,first_ms,last_ms,src_port,dst_port,tcp_flags,protocol,tos,src_as,dst_as,src_mask,dst_mask"

///|
/// 记录数组转 CSV 文本（含表头）。
pub fn records_csv(records : Array[FlowRecord]) -> String {
  let buf = StringBuilder()
  buf.write_string(CSV_HEADER)
  buf.write_char('\n')
  for r in records {
    buf.write_string(
      "\{r.src_addr},\{r.dst_addr},\{r.next_hop},\{r.input_if},\{r.output_if},\{r.packets},\{r.octets},\{r.first_ms},\{r.last_ms},\{r.src_port},\{r.dst_port},\{r.tcp_flags},\{r.protocol},\{r.tos},\{r.src_as},\{r.dst_as},\{r.src_mask},\{r.dst_mask}\n",
    )
  }
  buf.to_string()
}

///|
/// 聚合条目转 CSV（key,packets,octets,flows）。
pub fn top_csv(entries : Array[TopEntry]) -> String {
  let buf = StringBuilder()
  buf.write_string("key,packets,octets,flows\n")
  for e in entries {
    buf.write_string("\{e.key},\{e.packets},\{e.octets},\{e.flows}\n")
  }
  buf.to_string()
}

///|
/// 对齐文本表格。
pub fn render_table(
  headers : Array[String],
  rows : Array[Array[String]],
) -> String {
  let width : Array[Int32] = []
  for h in headers {
    width.push(h.length())
  }
  for row in rows {
    for i in 0..<headers.length() {
      if i < row.length() && row[i].length() > width[i] {
        width[i] = row[i].length()
      }
    }
  }
  let buf = StringBuilder()
  for i in 0..<headers.length() {
    if i > 0 {
      buf.write_string("  ")
    }
    buf.write_string(headers[i])
    for _ in 0..<(width[i] - headers[i].length()) {
      buf.write_char(' ')
    }
  }
  buf.write_char('\n')
  for row in rows {
    for i in 0..<headers.length() {
      if i > 0 {
        buf.write_string("  ")
      }
      let cell = if i < row.length() { row[i] } else { "" }
      buf.write_string(cell)
      for _ in 0..<(width[i] - cell.length()) {
        buf.write_char(' ')
      }
    }
    buf.write_char('\n')
  }
  buf.to_string()
}

///|
/// 流量汇总转 JSON。
pub fn summary_json(s : TrafficSummary) -> Json {
  {
    "flows": s.flows,
    "packets": int64_json(s.packets),
    "octets": int64_json(s.octets),
    "first_ms": int64_json(s.first_ms),
    "last_ms": int64_json(s.last_ms),
  }
}

///|
/// CSV 单元格转义：含逗号/引号/换行时加引号并双写引号。
pub fn csv_cell(text : String) -> String {
  if text.contains(",") || text.contains("\"") || text.contains("\n") {
    let parts = text.split("\"")
    "\"" + parts.join("\"\"") + "\""
  } else {
    text
  }
}

///|
/// Prometheus 标签值转义（反斜杠、引号、换行）。
pub fn prom_escape(text : String) -> String {
  let buf = StringBuilder()
  for ch in text {
    if ch == '\\' {
      buf.write_string("\\\\")
    } else if ch == '"' {
      buf.write_string("\\\"")
    } else if ch == '\n' {
      buf.write_string("\\n")
    } else {
      buf.write_char(ch)
    }
  }
  buf.to_string()
}

///|
/// 记录数组转 Prometheus 文本格式：以五元组为标签的
/// netflow_packets_total / netflow_octets_total 指标。
pub fn records_prometheus(records : Array[FlowRecord]) -> String {
  let buf = StringBuilder()
  for r in records {
    let labels = "proto=\"\{prom_escape(protocol_name(r.protocol))}\"," +
      "src=\"\{prom_escape(r.src_addr)}\",dst=\"\{prom_escape(r.dst_addr)}\"," +
      "src_port=\"\{r.src_port}\",dst_port=\"\{r.dst_port}\""
    buf.write_string("netflow_packets_total{\{labels}} \{r.packets}\n")
    buf.write_string("netflow_octets_total{\{labels}} \{r.octets}\n")
    buf.write_string(
      "netflow_duration_ms{\{labels}} \{r.last_ms - r.first_ms}\n",
    )
  }
  buf.to_string()
}

///|
/// 聚合条目转 Prometheus 文本（单一指标，键为标签）。
pub fn top_prometheus(metric : String, entries : Array[TopEntry]) -> String {
  let buf = StringBuilder()
  for e in entries {
    buf.write_string("\{metric}{key=\"\{prom_escape(e.key)}\"} \{e.packets}\n")
  }
  buf.to_string()
}

///|
/// 汇总转 Prometheus 文本。
pub fn summary_prometheus(s : TrafficSummary) -> String {
  let buf = StringBuilder()
  buf.write_string("netflow_flows_total \{s.flows}\n")
  buf.write_string("netflow_packets_total \{s.packets}\n")
  buf.write_string("netflow_octets_total \{s.octets}\n")
  buf.to_string()
}
