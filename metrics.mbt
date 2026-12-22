///|
/// 导出器表：按导出器地址维护独立的解析会话（模板缓存、序号、
/// 采样与统计互不干扰），支持跨导出器聚合统计与空闲清理。
///
/// UDP 采集端通常同时面对多台导出设备；每台设备的模板与
/// 序号空间相互独立，因此必须按源地址分会话解析。

///|
pub struct ExporterTable {
  mut keys : Array[String]
  mut parsers : Array[Parser]
  idle_ms : Int64
  mut purged : Int32
}

///|
/// 构造导出器表。`idle_ms` 为导出器空闲判定阈值（自其最近
/// 数据报的系统运行时刻起算），默认 30 分钟。
pub fn ExporterTable::new(idle_ms? : Int64) -> ExporterTable {
  {
    keys: [],
    parsers: [],
    idle_ms: match idle_ms {
      Some(v) if v > 0L => v
      _ => 1800000L
    },
    purged: 0,
  }
}

///|
/// 查找导出器下标；不存在时创建新会话。
fn ExporterTable::index_of(self : ExporterTable, key : String) -> Int32 {
  for i in 0..<self.keys.length() {
    if self.keys[i] == key {
      return i
    }
  }
  self.keys.push(key)
  self.parsers.push(Parser::new())
  self.keys.length() - 1
}

///|
/// 喂入一个数据报，按导出器分派到对应会话解析。
pub fn ExporterTable::feed(
  self : ExporterTable,
  key : String,
  datagram : Bytes,
) -> Array[FlowRecord] {
  let idx = self.index_of(key)
  self.parsers[idx].feed(datagram)
}

///|
/// 取（或创建）导出器会话。
pub fn ExporterTable::parser(self : ExporterTable, key : String) -> Parser {
  let idx = self.index_of(key)
  self.parsers[idx]
}

///|
/// 移除一个导出器会话，返回是否确实存在。
pub fn ExporterTable::remove(self : ExporterTable, key : String) -> Bool {
  for i in 0..<self.keys.length() {
    if self.keys[i] == key {
      ignore(self.keys.remove(i))
      ignore(self.parsers.remove(i))
      return true
    }
  }
  false
}

///|
/// 全部导出器键（地址文本）。
pub fn ExporterTable::keys(self : ExporterTable) -> Array[String] {
  let copy : Array[String] = []
  for k in self.keys {
    copy.push(k)
  }
  copy
}

///|
/// 导出器数量。
pub fn ExporterTable::count(self : ExporterTable) -> Int32 {
  self.keys.length()
}

///|
/// 清理空闲导出器（自最近数据报起超过 `idle_ms` 未活动）。
/// 返回清理数量。
pub fn ExporterTable::purge_idle(self : ExporterTable, now_ms : Int64) -> Int32 {
  let keep_keys : Array[String] = []
  let keep_parsers : Array[Parser] = []
  let mut purged = 0
  for i in 0..<self.keys.length() {
    let last = self.parsers[i].sys_uptime_ms()
    let idle = now_ms - last
    if last > 0L && idle > self.idle_ms {
      purged += 1
    } else {
      keep_keys.push(self.keys[i])
      keep_parsers.push(self.parsers[i])
    }
  }
  if purged > 0 {
    self.keys = keep_keys
    self.parsers = keep_parsers
    self.purged += purged
  }
  purged
}

///|
/// 累计清理数量。
pub fn ExporterTable::purged_count(self : ExporterTable) -> Int32 {
  self.purged
}

///|
/// 跨导出器汇总统计。
pub fn ExporterTable::aggregate_stats(self : ExporterTable) -> ExportStats {
  let total : ExportStats = {
    datagrams: 0,
    records: 0,
    bytes: 0,
    sequence_gaps: 0,
    malformed: 0,
    unknown_templates: 0,
    v5_datagrams: 0,
    v9_datagrams: 0,
  }
  for p in self.parsers {
    let s = p.stats()
    total.datagrams += s.datagrams
    total.records += s.records
    total.bytes += s.bytes
    total.sequence_gaps += s.sequence_gaps
    total.malformed += s.malformed
    total.unknown_templates += s.unknown_templates
    total.v5_datagrams += s.v5_datagrams
    total.v9_datagrams += s.v9_datagrams
  }
  total
}

///|
/// 逐导出器状态转 JSON（键 + 统计 + 模板数 + 采样信息）。
pub fn ExporterTable::exporters_json(self : ExporterTable) -> Json {
  let arr : Array[Json] = []
  for i in 0..<self.keys.length() {
    let p = self.parsers[i]
    arr.push({
      "exporter": self.keys[i],
      "stats": p.stats().json(),
      "templates": p.template_stats().templates,
      "sampling_interval": p.sampling_interval(),
      "sampling_algorithm": p.sampling_algorithm(),
    })
  }
  Json(arr)
}

///|
/// 整表状态转 JSON（汇总统计 + 逐导出器明细）。
pub fn ExporterTable::state_json(self : ExporterTable) -> Json {
  {
    "exporters": self.count(),
    "purged": self.purged,
    "stats": self.aggregate_stats().json(),
    "detail": self.exporters_json(),
  }
}
