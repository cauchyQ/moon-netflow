///|
/// MoonNetFlow CLI：离线解析、回放、聚合报告、UDP 采集与场景导出。

///|
/// 用 Node 读文件（本 CLI 固定以 js 后端运行；native 采集见 cmd/collect）。
extern "js" fn extern_read_bytes(path : String) -> Bytes? =
  #| path => {
  #|   try {
  #|     const fs = require("node:fs");
  #|     const stat = fs.statSync(path);
  #|     if (!stat.isFile() || stat.size > 1073741824) return undefined;
  #|     return fs.readFileSync(path);
  #|   } catch (_) { return undefined; }
  #| }

///|
#borrow(data)
extern "js" fn extern_write_bytes(path : String, data : Bytes) -> Bool =
  #| (path, data) => {
  #|   try {
  #|     const fs = require("node:fs");
  #|     fs.writeFileSync(path, data);
  #|     return true;
  #|   } catch (_) { return false; }
  #| }

///|
/// 读取文件字节；失败返回 None。
fn read_file_bytes(path : String) -> Bytes? {
  extern_read_bytes(path)
}

///|
/// 写文件字节；失败返回错误文本。
fn write_file_bytes(path : String, data : Bytes) -> String {
  if extern_write_bytes(path, data) {
    ""
  } else {
    "写入失败"
  }
}

///|
fn read_file(path : String) -> Int32 {
  let bytes = match read_file_bytes(path) {
    Some(b) => b
    None => {
      eprintln("无法读取 \{path}")
      return 2
    }
  }
  let parser = @netflow.Parser::new()
  let records = parser.feed(bytes)
  let stats = parser.stats()
  if stats.malformed > 0 {
    eprintln("警告: \{stats.malformed} 个畸形数据报")
  }
  println(@netflow.records_json_lines(records))
  for event in parser.audit_events() {
    eprintln(@netflow.format_event(event))
  }
  0
}

///|
fn replay_cmd(path : String) -> Int32 {
  let bytes = match read_file_bytes(path) {
    Some(b) => b
    None => {
      eprintln("无法读取 \{path}")
      return 2
    }
  }
  let parser = @netflow.Parser::new()
  let result = @netflow.replay_capture(bytes, parser) catch {
    e => {
      eprintln("回放失败: \{Repr(e)}")
      return 2
    }
  }
  let stats = parser.stats()
  println(
    "{\"datagrams\":\{result.datagrams},\"records\":\{result.records},\"malformed\":\{stats.malformed},\"sequence_gaps\":\{stats.sequence_gaps},\"unknown_templates\":\{stats.unknown_templates}}",
  )
  0
}

///|
fn replay_cmd_records(path : String) -> Int32 {
  let bytes = match read_file_bytes(path) {
    Some(b) => b
    None => {
      eprintln("无法读取 \{path}")
      return 2
    }
  }
  let parser = @netflow.Parser::new()
  let result = @netflow.replay_capture(bytes, parser) catch {
    e => {
      eprintln("回放失败: \{Repr(e)}")
      return 2
    }
  }
  println(@netflow.records_json_lines(result.decoded))
  let stats = parser.stats()
  eprintln(
    "\{result.datagrams} 个数据报，\{result.records} 条记录，畸形 \{stats.malformed}",
  )
  0
}

///|
fn report_cmd(
  path : String,
  top_n : Int32,
  format : String,
  scale : Bool,
) -> Int32 {
  let bytes = match read_file_bytes(path) {
    Some(b) => b
    None => {
      eprintln("无法读取 \{path}")
      return 2
    }
  }
  let parser = @netflow.Parser::new()
  // 捕获文件是 MOONFLOW1 容器（长度前缀 + 数据报），必须走容器回放路径。
  let result = @netflow.replay_capture(bytes, parser) catch {
    e => {
      eprintln("回放失败: \{Repr(e)}")
      return 2
    }
  }
  let records = result.decoded
  // --scale：按选项记录提取的采样间隔还原计数器（报告单列采样信息）
  if scale {
    let iv = parser.sampling_interval()
    if iv > 1L {
      for r in records {
        r.scale_by_sampling(iv)
      }
    }
  }
  let summary = @netflow.summarize(records)
  let by_octets = @netflow.top_by_octets(records, top_n)
  let by_packets = @netflow.top_by_packets(records, top_n)
  let talkers = @netflow.top_talkers(records, top_n)
  let targets = @netflow.top_targets(records, top_n)
  let ports = @netflow.top_ports(records, top_n)
  let protos = @netflow.protocol_distribution(records)
  if format == "json" {
    let report : Json = {
      "summary": @netflow.summary_json(summary),
      "top_by_octets": top_json(by_octets),
      "top_by_packets": top_json(by_packets),
      "top_talkers": top_json(talkers),
      "top_targets": top_json(targets),
      "top_ports": top_json(ports),
      "protocols": top_json(protos),
    }
    println(report.stringify())
  } else {
    print_table("按字节数 Top-N", by_octets)
    print_table("按包数 Top-N", by_packets)
    print_table("发送端 Top-N", talkers)
    print_table("接收端 Top-N", targets)
    print_table("端口 Top-N", ports)
    print_table("协议分布", protos)
    println(
      "总计: 流 \{summary.flows}，包 \{summary.packets}，字节 \{summary.octets}",
    )
  }
  0
}

///|
fn top_json(entries : Array[@netflow.TopEntry]) -> Json {
  let arr : Array[Json] = []
  for e in entries {
    arr.push({
      "key": e.key,
      "packets": @netflow.int64_json(e.packets),
      "octets": @netflow.int64_json(e.octets),
      "flows": e.flows,
    })
  }
  Json(arr)
}

///|
fn print_table(title : String, entries : Array[@netflow.TopEntry]) -> Unit {
  println(title)
  let rows : Array[Array[String]] = []
  for e in entries {
    rows.push([
      e.key,
      e.packets.to_string(),
      e.octets.to_string(),
      e.flows.to_string(),
    ])
  }
  println(@netflow.render_table(["key", "packets", "octets", "flows"], rows))
}

///|
/// UDP 采集由 native-only 的 cmd/collect 提供（socket 依赖会拖累 js 后端）。
/// cmd/main 固定 js 后端，负责离线解析/回放/报告/生成捕获文件。

///|
fn mkv9_cmd(
  path : String,
  scenario_name : String,
  records : Int32,
  seed : Int64,
) -> Int32 {
  let scenario = try {
    match scenario_name {
      "stable" => @netflow.stable_v9(seed, records)
      "sampled" => @netflow.sampled_v9(seed, records, 100L)
      "retransmit" => @netflow.template_retransmit_v9(seed, records)
      "change" => @netflow.template_change_v9(seed, records)
      "reorder" => @netflow.reorder_v9(seed, records)
      "surge" => @netflow.surge_v9(seed, records)
      "v5" => @netflow.stable_v5(seed, records)
      "mixed" => @netflow.mixed_versions(seed, records)
      "icmp" => @netflow.icmp_flood_v9(seed, records)
      "v6" => @netflow.ipv6_v9(seed, records)
      "enterprise" => @netflow.enterprise_v9(seed, records)
      "v5sampled" => @netflow.v5_sampled(seed, records)
      "gap" => @netflow.sequence_gap_v9(seed, records)
      _ => {
        eprintln("未知场景: \{scenario_name}")
        return 2
      }
    }
  } catch {
    e => {
      eprintln("场景构造失败: \{Repr(e)}")
      return 2
    }
  }
  let writer = @netflow.CaptureWriter::new()
  for d in scenario.datagrams {
    writer.add(d)
  }
  let err = write_file_bytes(path, writer.finish())
  if !err.is_empty() {
    eprintln("写入失败 \{path}: \{err}")
    return 2
  }
  println(
    "已写出场景 \{scenario.name}: \{scenario.datagrams.length()} 个数据报到 \{path}",
  )
  0
}

///|
fn usage() -> String {
  let text =
    #|MoonNetFlow CLI
    #|
    #|用法:
    #|  moon run --target js cmd/main -- parse <文件>
    #|                                               解析单个数据报（v5/v9 自动识别），输出 JSON 行
    #|  moon run --target js cmd/main -- replay <捕获文件>
    #|                                               回放捕获文件（MOONFLOW1 格式），输出汇总
    #|  moon run --target js cmd/main -- report <文件> [top-n] [json|table] [--scale]
    #|                                               聚合报告：Top-N 与协议分布；--scale 按采样率还原计数
    #|  moon run --target js cmd/main -- stats <捕获文件>
    #|                                               解析统计 + 模板缓存 + 审计摘要（JSON）
    #|  moon run --target js cmd/main -- audit <捕获文件>
    #|                                               逐条输出审计事件
    #|  moon run --target js cmd/main -- export <捕获文件> <csv|jsonl|prom>
    #|                                               导出记录为 CSV / JSON 行 / Prometheus 文本
    #|  moon run --target js cmd/main -- fields      列出 v9 字段字典
    #|  moon run --target js cmd/main -- version     版本信息
    #|  moon run cmd/collect -- <端口> [上限]    UDP 监听并逐记录输出 JSON 行（仅 native）
    #|  moon run --target js cmd/main -- mkv9 <文件> <场景> [记录数] [种子]
    #|                                               生成捕获文件；场景见 --scenarios
    #|  moon run --target js cmd/main -- scenarios   列出可用场景
    #|  moon run --target js cmd/main -- help        显示本帮助
  text
}

///|
fn scenarios_text() -> String {
  let text =
    #|可用场景:
    #|  stable     稳定低流量（v9 模板只发一次）
    #|  sampled    采样导出（含采样选项模板与选项数据）
    #|  retransmit 模板每个数据报重传
    #|  change     中途重定义模板（同 id 不同字段）
    #|  reorder    数据流先于模板到达
    #|  surge      后 1/3 流量突增
    #|  v5         v5 稳定流量
    #|  mixed      v5 与 v9 交错
    #|  icmp       ICMP 突发（后 1/3 突增）
    #|  v6         IPv6 模板与流量
    #|  enterprise Cisco 企业字段（NBAR 应用名）
    #|  v5sampled  v5 按包采样（间隔 100）
    #|  gap        后半段序号 +10（丢包缺口）
  text
}

///|
/// 解析统计 + 模板缓存 + 审计摘要，输出 JSON。
fn stats_cmd(path : String) -> Int32 {
  let bytes = match read_file_bytes(path) {
    Some(b) => b
    None => {
      eprintln("无法读取 \{path}")
      return 2
    }
  }
  let parser = @netflow.Parser::new()
  let result = @netflow.replay_capture(bytes, parser) catch {
    e => {
      eprintln("回放失败: \{Repr(e)}")
      return 2
    }
  }
  let stats = parser.stats()
  let templates = parser.template_stats()
  let audit = @netflow.summarize_events(parser.audit_events())
  let report : Json = {
    "records": result.records,
    "stats": stats.json(),
    "templates": {
      "active": templates.templates,
      "hits": templates.hits,
      "misses": templates.misses,
      "redefinitions": templates.redefinitions,
      "expirations": templates.expirations,
      "evictions": templates.evictions,
      "retransmissions": templates.retransmissions,
    },
    "audit": @netflow.audit_summary_json(audit),
    "sampling_interval": @netflow.int64_json(parser.sampling_interval()),
    "sampling_algorithm": parser.sampling_algorithm(),
  }
  println(report.stringify())
  0
}

///|
/// 逐条输出审计事件。
fn audit_cmd(path : String) -> Int32 {
  let bytes = match read_file_bytes(path) {
    Some(b) => b
    None => {
      eprintln("无法读取 \{path}")
      return 2
    }
  }
  let parser = @netflow.Parser::new()
  ignore(
    @netflow.replay_capture(bytes, parser) catch {
      e => {
        eprintln("回放失败: \{Repr(e)}")
        return 2
      }
    },
  )
  println(@netflow.events_json_lines(parser.audit_events()))
  0
}

///|
/// 列出 v9 字段字典。
fn fields_cmd() -> Int32 {
  println("code\tname\twidth\tkind\tdescription")
  for code in @netflow.known_field_types() {
    match @netflow.field_spec(code) {
      Some(s) => {
        let width = if s.length > 0 { s.length.to_string() } else { "var" }
        println(
          "\{code}\t\{s.name}\t\{width}\t\{@netflow.field_kind_name(s.kind)}\t\{@netflow.field_description(code)}",
        )
      }
      None => ()
    }
  }
  0
}

///|
/// 导出捕获文件为 csv / jsonl / prom 文本。
fn export_cmd(path : String, format : String) -> Int32 {
  let bytes = match read_file_bytes(path) {
    Some(b) => b
    None => {
      eprintln("无法读取 \{path}")
      return 2
    }
  }
  let parser = @netflow.Parser::new()
  let result = @netflow.replay_capture(bytes, parser) catch {
    e => {
      eprintln("回放失败: \{Repr(e)}")
      return 2
    }
  }
  match format {
    "csv" => println(@netflow.records_csv(result.decoded))
    "jsonl" => println(@netflow.records_json_lines(result.decoded))
    "prom" => println(@netflow.records_prometheus(result.decoded))
    _ => {
      eprintln("未知导出格式: \{format}（支持 csv/jsonl/prom）")
      return 2
    }
  }
  0
}

///|
/// 版本信息。
fn version_text() -> String {
  "MoonNetFlow 0.1.0 (NetFlow v5/v9 parser, collector, report & replay)"
}

///|
fn parse_int(text : String, what : String) -> Int32 {
  @string.from_str(text) catch {
    _ => {
      eprintln("非法\{what}: \{text}")
      @env.exit(2)
    }
  }
}

///|
fn main {
  // js/Node 下 @env.args() 是完整 process.argv：[node, 脚本, ...参数]，
  // 前两项是解释器与脚本路径，故从 [2:] 开始取程序参数。
  let args = @env.args()[2:]
  match args {
    ["parse", path] => @env.exit(read_file(path))
    ["replay", path, "--records"] => @env.exit(replay_cmd_records(path))
    ["replay", path] => @env.exit(replay_cmd(path))
    ["report", path, top_n, format, "--scale"] => {
      let n = parse_int(top_n, "top-n")
      @env.exit(report_cmd(path, n, format, true))
    }
    ["report", path, top_n, format] => {
      let n = parse_int(top_n, "top-n")
      @env.exit(report_cmd(path, n, format, false))
    }
    ["report", path, top_n] => {
      let n = parse_int(top_n, "top-n")
      @env.exit(report_cmd(path, n, "table", false))
    }
    ["report", path] => @env.exit(report_cmd(path, 10, "table", false))
    ["mkv9", path, name, records, seed] => {
      let n = parse_int(records, "记录数")
      let s : Int64 = @string.from_str(seed) catch {
        _ => {
          eprintln("非法种子: \{seed}")
          @env.exit(2)
        }
      }
      @env.exit(mkv9_cmd(path, name, n, s))
    }
    ["mkv9", path, name] => @env.exit(mkv9_cmd(path, name, 200, 42L))
    ["stats", path] => @env.exit(stats_cmd(path))
    ["audit", path] => @env.exit(audit_cmd(path))
    ["export", path, format] => @env.exit(export_cmd(path, format))
    ["fields"] => @env.exit(fields_cmd())
    ["version"] => println(version_text())
    ["scenarios"] => println(scenarios_text())
    ["help"] => println(usage())
    _ => {
      eprintln(usage())
      @env.exit(2)
    }
  }
}
