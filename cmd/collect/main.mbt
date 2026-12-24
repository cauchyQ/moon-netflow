///|
/// UDP 采集入口（仅 native 后端）：监听端口，按来源导出器分会话解析，
/// 逐条输出 JSON 行。
///
/// 用法：
///   moon run cmd/collect -- <端口> [上限]

///|
async fn collect_cmd(port : Int32, limit : Int32) -> Int32 {
  let addr = @socket.Addr::parse("0.0.0.0:\{port}") catch {
    e => {
      @stdio.stderr.text.write_string("非法监听地址: \{Repr(e)}\n")
      return 2
    }
  }
  let server = @socket.UdpServer::UdpServer(addr) catch {
    e => {
      @stdio.stderr.text.write_string(
        "无法绑定 UDP 端口 \{port}: \{Repr(e)}\n",
      )
      return 2
    }
  }
  @stdio.stderr.text.write_string(
    "监听 0.0.0.0:\{port}，最多接收 \{limit} 个数据报\n",
  )
  // 按来源地址隔离导出器会话：每台设备的模板与序号空间相互独立
  let table = @netflow.ExporterTable::new()
  let mut received = 0
  while received < limit {
    let (datagram, source) = server.recv() catch {
      e => {
        @stdio.stderr.text.write_string("接收失败: \{Repr(e)}\n")
        continue
      }
    }
    received += 1
    let records = table.feed(source.to_string(), datagram)
    for r in records {
      println(@netflow.record_json(r).stringify())
    }
  }
  let stats = table.aggregate_stats()
  @stdio.stderr.text.write_string(
    "收到 \{stats.datagrams} 个数据报（\{table.count()} 个导出器），解码 \{stats.records} 条记录，畸形 \{stats.malformed}，序号缺口 \{stats.sequence_gaps}，未知模板 \{stats.unknown_templates}\n",
  )
  0
}

///|
async fn parse_int(text : String, what : String) -> Int32 {
  @string.from_str(text) catch {
    _ => {
      @stdio.stderr.text.write_string("非法\{what}: \{text}\n")
      @env.exit(2)
    }
  }
}

///|
fn main {
  let args = @env.args()[1:]
  match args {
    [port, limit] => {
      let p = parse_int(port, "端口")
      let lim = parse_int(limit, "上限")
      @env.exit(collect_cmd(p, lim))
    }
    [port] => {
      let p = parse_int(port, "端口")
      @env.exit(collect_cmd(p, 0x7fffffff))
    }
    _ => {
      @stdio.stderr.text.write_string(
        "用法: moon run cmd/collect -- <端口> [上限]\n",
      )
      @env.exit(2)
    }
  }
}
