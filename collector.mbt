///|
/// 采集器统计。
pub struct ExportStats {
  mut datagrams : Int32
  mut records : Int32
  mut bytes : Int32
  mut sequence_gaps : Int32
  mut malformed : Int32
  mut unknown_templates : Int32
  mut v5_datagrams : Int32
  mut v9_datagrams : Int32
}

///|
/// 解析会话：跨数据报维护 v9 模板缓存、序号缺口、采样信息与
/// 审计事件。采集器按导出器（源地址）各持有一个 Parser。
pub struct Parser {
  mut cache : TemplateCache
  mut limits : Limits
  mut stats : ExportStats
  audit : AuditLog
  mut last_sequence : Int64
  mut have_sequence : Bool
  mut sampling_interval : Int64
  mut sampling_algorithm : Int32
  mut sys_uptime_ms : Int64
}

///|
/// 模板默认存活时长（毫秒，导出器时钟）。
const TEMPLATE_TTL_MS : Int64 = 1800000L

///|
pub fn Parser::new() -> Parser {
  {
    cache: TemplateCache::new(),
    limits: Limits::default(),
    stats: {
      datagrams: 0,
      records: 0,
      bytes: 0,
      sequence_gaps: 0,
      malformed: 0,
      unknown_templates: 0,
      v5_datagrams: 0,
      v9_datagrams: 0,
    },
    audit: AuditLog::new(),
    last_sequence: 0L,
    have_sequence: false,
    sampling_interval: 0L,
    sampling_algorithm: 0,
    sys_uptime_ms: 0L,
  }
}

///|
/// 按自定义上限构造。
pub fn Parser::new_with(limits : Limits, max_templates : Int32) -> Parser {
  let p = Parser::new()
  p.limits = limits
  p.cache = TemplateCache::new(max_templates~)
  p
}

///|
/// 统计快照。
pub fn Parser::stats(self : Parser) -> ExportStats {
  self.stats
}

///|
/// 模板缓存统计快照。
pub fn Parser::template_stats(self : Parser) -> TemplateStats {
  self.cache.stats()
}

///|
/// 审计事件副本。
pub fn Parser::audit_events(self : Parser) -> Array[AuditEvent] {
  self.audit.events()
}

///|
/// 最近一次选项数据流报告的采样间隔（0 表示未采样或未见报告）。
pub fn Parser::sampling_interval(self : Parser) -> Int64 {
  self.sampling_interval
}

///|
/// 最近一次选项数据流报告的采样算法。
pub fn Parser::sampling_algorithm(self : Parser) -> Int32 {
  self.sampling_algorithm
}

///|
/// 最近一个数据报的导出器运行时长（毫秒）。
pub fn Parser::sys_uptime_ms(self : Parser) -> Int64 {
  self.sys_uptime_ms
}

///|
/// 把版本号映射为枚举。
pub fn version_of(version : Int32) -> Version? {
  match version {
    5 => Some(Version::V5)
    9 => Some(Version::V9)
    _ => None
  }
}

///|
/// 喂入一个数据报，返回解码出的流记录。
///
/// 解码失败不会回抛：计入 malformed 与审计事件——采集器不应因
/// 单个坏包停机。版本按前两个字节分派。
pub fn Parser::feed(self : Parser, datagram : Bytes) -> Array[FlowRecord] {
  self.stats.datagrams += 1
  self.stats.bytes += datagram.length()
  if datagram.length() < 2 {
    self.stats.malformed += 1
    self.audit.add(Malformed("datagram shorter than version field"))
    return []
  }
  let version = Byte::to_int(datagram[0]) * 256 + Byte::to_int(datagram[1])
  match version_of(version) {
    Some(Version::V5) => self.feed_v5(datagram)
    Some(Version::V9) => self.feed_v9(datagram)
    _ => {
      self.stats.malformed += 1
      self.audit.add(Malformed("unsupported version \{version}"))
      []
    }
  }
}

///|
fn Parser::feed_v5(self : Parser, datagram : Bytes) -> Array[FlowRecord] {
  self.stats.v5_datagrams += 1
  let d = decode_v5(datagram) catch {
    e => {
      self.stats.malformed += 1
      self.audit.add(Malformed("\{Repr(e)}"))
      return []
    }
  }
  self.sys_uptime_ms = d.sys_uptime_ms
  if d.sampling_mode() != 0 {
    self.sampling_interval = d.sampling_interval().to_int64()
    self.sampling_algorithm = d.sampling_mode()
  }
  self.stats.records += d.records.length()
  d.records
}

///|
fn Parser::feed_v9(self : Parser, datagram : Bytes) -> Array[FlowRecord] {
  self.stats.v9_datagrams += 1
  let frames = decode_v9_frames(datagram) catch {
    e => {
      self.stats.malformed += 1
      self.audit.add(Malformed("\{Repr(e)}"))
      return []
    }
  }
  self.limits.validate_v9_frames(frames) catch {
    e => {
      self.stats.malformed += 1
      self.audit.add(Malformed("\{Repr(e)}"))
      return []
    }
  }
  self.sys_uptime_ms = frames.header.sys_uptime_ms
  // 序号缺口：导出器重启（序号回绕到 0 且上次接近上限）不算缺口，
  // 但作为重启事件记入审计；其它回退同样视为重启。
  if self.have_sequence {
    let seq = frames.header.sequence
    let wrap = seq == 0L && self.last_sequence >= 0x7fffffffL
    if seq < self.last_sequence && !wrap {
      self.stats.sequence_gaps += 1
      self.audit.add(SequenceReset(self.last_sequence, seq))
    } else if seq != self.last_sequence + 1 && !wrap {
      self.stats.sequence_gaps += 1
      self.audit.add(SequenceGap(self.last_sequence + 1, seq))
    } else if wrap {
      self.audit.add(SequenceReset(self.last_sequence, seq))
    }
  }
  self.last_sequence = frames.header.sequence
  self.have_sequence = true
  let now = frames.header.sys_uptime_ms
  for id in self.cache.expire_with_ids(now) {
    self.audit.add(TemplateExpired(id))
  }
  let records : Array[FlowRecord] = []
  for flowset in frames.flowsets {
    match flowset {
      Template(templates) | OptionsTemplate(templates) =>
        for t in templates {
          self.register_template(t, now)
        }
      Data(template_id, body) =>
        match self.cache.lookup(template_id) {
          Some(template) => {
            if template.scope_len > 0 {
              self.apply_options(template, body)
              continue
            }
            let decoded = decode_v9_records(template, body) catch {
              e => {
                self.stats.malformed += 1
                self.audit.add(Malformed("\{Repr(e)}"))
                continue
              }
            }
            self.stats.records += decoded.length()
            for r in decoded {
              records.push(r)
            }
          }
          None => {
            self.stats.unknown_templates += 1
            self.audit.add(MissingTemplate(template_id))
          }
        }
    }
  }
  records
}

///|
fn Parser::register_template(
  self : Parser,
  t : TemplateRecord,
  now_ms : Int64,
) -> Unit {
  self.limits.validate_template(t) catch {
    e => {
      self.stats.malformed += 1
      self.audit.add(Malformed("\{Repr(e)}"))
      return
    }
  }
  let evicted_before = self.cache.last_evicted()
  self.cache.register(t, now_ms, TEMPLATE_TTL_MS) catch {
    NetflowError::DuplicateTemplate(id) =>
      // 未过期重定义：计数在缓存统计中，审计记录冲突事件
      self.audit.add(TemplateConflict(id))
    e => {
      self.stats.malformed += 1
      self.audit.add(Malformed("\{Repr(e)}"))
    }
  }
  let evicted_after = self.cache.last_evicted()
  if evicted_after >= 0 && evicted_after != evicted_before {
    self.audit.add(TemplateEvicted(evicted_after))
  }
  self.audit.add(TemplateDefined(t.template_id, t.fields.length()))
}

///|
/// 应用选项数据流：仅提取采样信息，不产出流记录。
fn Parser::apply_options(
  self : Parser,
  template : TemplateRecord,
  body : Bytes,
) -> Unit {
  guard template.scope_len > 0 else { return }
  let decoded = decode_v9_records(template, body) catch {
    e => {
      self.stats.malformed += 1
      self.audit.add(Malformed("\{Repr(e)}"))
      return
    }
  }
  // 选项记录以 extra 承载：34 = SAMPLING_INTERVAL，35 = SAMPLING_ALGORITHM
  let mut updated = false
  for rec in decoded {
    match rec.extra.get(34) {
      Some(raw) => {
        let v = read_numeric(raw)
        if v != self.sampling_interval {
          self.sampling_interval = v
          updated = true
        }
      }
      None => ()
    }
    match rec.extra.get(35) {
      Some(raw) => {
        let v = Int64::to_int(read_numeric(raw))
        if v != self.sampling_algorithm {
          self.sampling_algorithm = v
          updated = true
        }
      }
      None => ()
    }
  }
  if updated {
    self.audit.add(
      SamplingUpdated(self.sampling_interval, self.sampling_algorithm),
    )
  }
}

///|
/// 按模板解码一条数据流集的全部记录。
pub fn decode_v9_records(
  template : TemplateRecord,
  body : Bytes,
) -> Array[FlowRecord] raise NetflowError {
  let width = template_width(template)
  guard width > 0 else { raise NetflowError::BadFieldLength(0, 0) }
  guard body.length() % width == 0 else {
    raise NetflowError::BadLength(width, body.length() % width)
  }
  let out : Array[FlowRecord] = []
  let mut offset = 0
  while offset < body.length() {
    let rec = FlowRecord::empty()
    for f in template.fields {
      let raw = body[offset:offset + f.length].to_owned()
      offset += f.length
      map_field(rec, f, raw)
    }
    out.push(rec)
  }
  out
}

///|
/// 把单个字段的原始字节写入流记录：已知类型按字典解码并映射到
/// 公共字段，未知类型保留在 `extra` 中。
fn map_field(
  rec : FlowRecord,
  f : TemplateField,
  raw : Bytes,
) -> Unit raise NetflowError {
  if f.enterprise != 0L {
    rec.extra[f.field_type] = raw
    return
  }
  match field_spec(f.field_type) {
    None => rec.extra[f.field_type] = raw
    Some(spec) => {
      let value = read_numeric(raw)
      match f.field_type {
        1 => rec.octets = value
        2 => rec.packets = value
        4 => rec.protocol = Int64::to_int(value)
        5 => rec.tos = Int64::to_int(value)
        6 => rec.tcp_flags = Int64::to_int(value)
        7 => rec.src_port = Int64::to_int(value)
        9 => rec.src_mask = Int64::to_int(value)
        10 => rec.input_if = Int64::to_int(value)
        11 => rec.dst_port = Int64::to_int(value)
        13 => rec.dst_mask = Int64::to_int(value)
        14 => rec.output_if = Int64::to_int(value)
        16 => rec.src_as = Int64::to_int(value)
        17 => rec.dst_as = Int64::to_int(value)
        21 => rec.last_ms = value
        22 => rec.first_ms = value
        240 => rec.src_port = Int64::to_int(value)
        241 => rec.dst_port = Int64::to_int(value)
        _ =>
          match spec.kind {
            Ipv4 => {
              guard raw.length() == 4 else {
                raise NetflowError::BadFieldLength(f.field_type, raw.length())
              }
              let text = format_ipv4(value)
              match f.field_type {
                8 => rec.src_addr = text
                12 => rec.dst_addr = text
                15 => rec.next_hop = text
                225 => rec.src_addr = text
                226 => rec.dst_addr = text
                _ => rec.extra[f.field_type] = raw
              }
            }
            Ipv6 => {
              let text = format_ipv6(raw)
              match f.field_type {
                27 => rec.src_addr = text
                28 => rec.dst_addr = text
                62 => rec.next_hop = text
                _ => rec.extra[f.field_type] = raw
              }
            }
            Mac => {
              let text = format_mac(raw)
              match f.field_type {
                56 | 57 => rec.extra[f.field_type] = @utf8.encode(text)
                _ => rec.extra[f.field_type] = raw
              }
            }
            VarString => {
              let text = decode_string(raw)
              rec.extra[f.field_type] = @utf8.encode(text)
            }
            _ => rec.extra[f.field_type] = raw
          }
      }
    }
  }
}

///|
/// 把 1–8 字节大端原始字节读成整数（支持 RFC 规定的缩减编码）。
fn read_numeric(raw : Bytes) -> Int64 {
  let mut v = 0L
  for b in raw {
    v = v * 256L + Byte::to_int64(b)
  }
  v
}

///|
/// 变长字符串解码：UTF-8 失败时退化为字节的十六进制文本。
fn decode_string(raw : Bytes) -> String {
  @utf8.decode(raw) catch {
    _ => bytes_hex(raw)
  }
}

///|
/// 原始字节转小写十六进制文本。
fn bytes_hex(raw : Bytes) -> String {
  let buf = StringBuilder()
  for b in raw {
    let v = Byte::to_int(b)
    buf.write_string(if v >= 16 { hex4(v) } else { "0\{hex4(v)}" })
  }
  buf.to_string()
}

///|
/// 统计快照转 JSON。
pub fn ExportStats::json(self : ExportStats) -> Json {
  {
    "datagrams": self.datagrams,
    "records": self.records,
    "bytes": self.bytes,
    "sequence_gaps": self.sequence_gaps,
    "malformed": self.malformed,
    "unknown_templates": self.unknown_templates,
    "v5_datagrams": self.v5_datagrams,
    "v9_datagrams": self.v9_datagrams,
  }
}

///|
/// 统计快照转单行文本。
pub fn ExportStats::describe(self : ExportStats) -> String {
  "datagrams=\{self.datagrams} (v5 \{self.v5_datagrams}/v9 \{self.v9_datagrams}), records=\{self.records}, bytes=\{self.bytes}, gaps=\{self.sequence_gaps}, malformed=\{self.malformed}, unknown_templates=\{self.unknown_templates}"
}

///|
/// 采集器整体状态转 JSON（统计 + 模板缓存 + 采样信息）。
pub fn Parser::state_json(self : Parser) -> Json {
  {
    "stats": self.stats.json(),
    "templates": self.cache.stats().templates,
    "template_hits": self.cache.stats().hits,
    "template_misses": self.cache.stats().misses,
    "sampling_interval": self.sampling_interval,
    "sampling_algorithm": self.sampling_algorithm,
    "sys_uptime_ms": self.sys_uptime_ms,
  }
}

///|
/// 重置解析会话：统计、缓存与审计清零，保留上限配置。
pub fn Parser::reset(self : Parser) -> Unit {
  self.stats = {
    datagrams: 0,
    records: 0,
    bytes: 0,
    sequence_gaps: 0,
    malformed: 0,
    unknown_templates: 0,
    v5_datagrams: 0,
    v9_datagrams: 0,
  }
  self.cache = TemplateCache::new(max_templates=self.limits.templates)
  self.audit.clear()
  self.last_sequence = 0L
  self.have_sequence = false
  self.sampling_interval = 0L
  self.sampling_algorithm = 0
  self.sys_uptime_ms = 0L
}

///|
/// 按采样率还原计数器：采样流的值乘以间隔得到估计值。
/// 未采样（interval=0）时原样返回。
pub fn scale_counter(value : Int64, interval : Int64) -> Int64 {
  if interval <= 1L {
    value
  } else {
    value * interval
  }
}
