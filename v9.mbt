///|
/// NetFlow v9 头（20 字节）。count 是流集数。
pub struct V9Header {
  version : Int32
  count : Int32
  sys_uptime_ms : Int64
  unix_secs : Int64
  sequence : Int64
  source_id : Int64
}

///|
/// 模板中的一个字段声明。企业字段的 `enterprise` 为企业编号。
pub struct TemplateField {
  field_type : Int32
  length : Int32
  enterprise : Int64
}

///|
/// 模板记录：普通模板与选项模板共用；选项模板的
/// `scope_len` 为 scope 字段总长，普通模板为 0。
pub struct TemplateRecord {
  template_id : Int32
  scope_len : Int32
  fields : Array[TemplateField]
}

///|
/// v9 流集。数据流集的 id 即其模板 id（256–65535）。
pub enum FlowSet {
  Template(Array[TemplateRecord])
  OptionsTemplate(Array[TemplateRecord])
  Data(Int32, Bytes)
}

///|
/// v9 数据报的帧结构。
pub struct V9Frames {
  header : V9Header
  flowsets : Array[FlowSet]
}

///|
/// v9 头固定长度（字节）。
pub const V9_HEADER_LEN : Int32 = 20

///|
/// 单个数据报允许的最大流集数（防御值）。
pub const V9_MAX_FLOWSETS : Int32 = 64

///|
/// 单个模板允许的最大字段数（防御值）。
pub const V9_MAX_TEMPLATE_FIELDS : Int32 = 128

///|
/// 解析 v9 数据报帧。
///
/// 选项数据流集的 id 为对应选项模板 id（≥256），与普通数据流集
/// 同规则；模板与选项模板流集固定使用 0 与 1。
pub fn decode_v9_frames(datagram : Bytes) -> V9Frames raise NetflowError {
  guard datagram.length() >= V9_HEADER_LEN else {
    raise NetflowError::Truncated(V9_HEADER_LEN, datagram.length())
  }
  let r = WireReader::new(datagram)
  let version = r.u16()
  guard version == 9 else { raise NetflowError::BadVersion(version) }
  let count = r.u16()
  guard count <= V9_MAX_FLOWSETS else { raise NetflowError::BadCount(count) }
  let sys_uptime_ms = r.u32()
  let unix_secs = r.u32()
  let sequence = r.u32()
  let source_id = r.u32()
  let flowsets : Array[FlowSet] = []
  for _ in 0..<count {
    let flowset_id = r.u16()
    let length = r.u16()
    guard length >= 4 else {
      raise NetflowError::BadFlowSetLength(flowset_id, length)
    }
    let body_len = length - 4
    guard r.remaining() >= body_len else {
      raise NetflowError::Truncated(length, r.remaining() + 4)
    }
    let body = r.bytes(body_len)
    if flowset_id == 0 {
      flowsets.push(FlowSet::Template(parse_template_flowset(body)))
    } else if flowset_id == 1 {
      flowsets.push(
        FlowSet::OptionsTemplate(parse_options_template_flowset(body)),
      )
    } else if flowset_id >= 256 {
      flowsets.push(FlowSet::Data(flowset_id, body))
    } else {
      raise NetflowError::BadFlowSetLength(flowset_id, length)
    }
  }
  {
    header: { version, count, sys_uptime_ms, unix_secs, sequence, source_id, },
    flowsets,
  }
}

///|
/// 解析模板流集体。企业字段占 6 字节（类型、长度加 4 字节企业编号）。
fn parse_template_flowset(
  body : Bytes,
) -> Array[TemplateRecord] raise NetflowError {
  let r = WireReader::new(body)
  let out : Array[TemplateRecord] = []
  while r.remaining() >= 4 {
    let template_id = r.u16()
    let field_count = r.u16()
    guard field_count <= V9_MAX_TEMPLATE_FIELDS else {
      raise NetflowError::FieldCountTooMany(field_count)
    }
    let fields = parse_fields(r, field_count)
    out.push({ template_id, scope_len: 0, fields, })
  }
  out
}

///|
/// 解析选项模板流集体：每条记录为模板 id、scope 总长、
/// 选项字段总长，之后按字节累计切分 scope 字段与选项字段。
fn parse_options_template_flowset(
  body : Bytes,
) -> Array[TemplateRecord] raise NetflowError {
  let r = WireReader::new(body)
  let out : Array[TemplateRecord] = []
  while r.remaining() >= 6 {
    let template_id = r.u16()
    let scope_length = r.u16()
    let option_length = r.u16()
    let scope_fields = parse_fields_until(r, scope_length)
    let option_fields = parse_fields_until(r, option_length)
    let fields : Array[TemplateField] = []
    for f in scope_fields {
      fields.push(f)
    }
    for f in option_fields {
      fields.push(f)
    }
    guard fields.length() <= V9_MAX_TEMPLATE_FIELDS else {
      raise NetflowError::FieldCountTooMany(fields.length())
    }
    out.push({ template_id, scope_len: scope_length, fields, })
  }
  out
}

///|
/// 按声明条数读取字段（普通模板用）。
fn parse_fields(
  r : WireReader,
  field_count : Int32,
) -> Array[TemplateField] raise NetflowError {
  let out : Array[TemplateField] = []
  for _ in 0..<field_count {
    out.push(parse_field(r))
  }
  out
}

///|
/// 按累计字节长度读取字段（选项模板用，支持变长字段）。
fn parse_fields_until(
  r : WireReader,
  want : Int32,
) -> Array[TemplateField] raise NetflowError {
  let out : Array[TemplateField] = []
  let mut got = 0
  while got < want {
    guard r.remaining() >= 4 else { raise NetflowError::Truncated(want, got) }
    let field = parse_field(r)
    guard field.length > 0 else {
      raise NetflowError::BadFieldLength(field.field_type, field.length)
    }
    got += field.length
    out.push(field)
  }
  guard got == want else { raise NetflowError::BadScopeLength(want, got) }
  guard out.length() <= V9_MAX_TEMPLATE_FIELDS else {
    raise NetflowError::FieldCountTooMany(out.length())
  }
  out
}

///|
/// 读取一个字段声明。企业位（bit 15）置位时随后读 4 字节企业编号。
fn parse_field(r : WireReader) -> TemplateField raise NetflowError {
  guard r.remaining() >= 4 else {
    raise NetflowError::Truncated(
      r.consumed() + 4,
      r.consumed() + r.remaining(),
    )
  }
  let raw_type = r.u16()
  let length = r.u16()
  if (raw_type & 0x8000) != 0 {
    let enterprise = r.u32()
    { field_type: raw_type & 0x7fff, length, enterprise, }
  } else {
    { field_type: raw_type, length, enterprise: 0L, }
  }
}

///|
/// 模板字段总宽（字节）。
pub fn template_width(t : TemplateRecord) -> Int32 {
  t.fields.fold(init=0, fn(acc, f) { acc + f.length })
}

///|
/// 两个模板是否字段完全一致（用于区分合法重传与未过期重定义）。
pub fn templates_equal(a : TemplateRecord, b : TemplateRecord) -> Bool {
  if a.scope_len != b.scope_len || a.fields.length() != b.fields.length() {
    return false
  }
  for i in 0..<a.fields.length() {
    let fa = a.fields[i]
    let fb = b.fields[i]
    if fa.field_type != fb.field_type ||
      fa.length != fb.length ||
      fa.enterprise != fb.enterprise {
      return false
    }
  }
  true
}

///|
/// 模板中选项字段（scope 之后）的总宽度。
pub fn template_option_width(t : TemplateRecord) -> Int32 {
  template_width(t) - t.scope_len
}

///|
/// 模板记录中 scope 字段的总宽度。
pub fn template_scope_width(t : TemplateRecord) -> Int32 {
  t.scope_len
}

///|
/// 按模板宽度核算数据流集内记录数。长度不能整除时报
/// `BadFlowSetLength`——数据流集尾部半条记录意味着模板与
/// 导出端不一致或数据损坏。
pub fn data_record_count(
  template : TemplateRecord,
  body : Bytes,
) -> Int32 raise NetflowError {
  let width = template_width(template)
  guard width > 0 else { raise NetflowError::BadFieldLength(0, width) }
  let count = body.length() / width
  guard count * width == body.length() else {
    raise NetflowError::BadFlowSetLength(body.length(), body.length() % width)
  }
  count
}

///|
/// 把选项数据流集体按选项模板切分为单条选项记录。
/// 每条选项记录 = scope 字段 + 选项字段，宽度分别为
/// `scope_len` 与 `template_option_width`。
pub fn split_option_records(
  template : TemplateRecord,
  body : Bytes,
) -> Array[Bytes] raise NetflowError {
  let width = template_width(template)
  guard width > 0 else { raise NetflowError::BadScopeLength(0, width) }
  guard body.length() % width == 0 else {
    raise NetflowError::BadFlowSetLength(body.length(), body.length() % width)
  }
  let out : Array[Bytes] = []
  let mut off = 0
  while off < body.length() {
    out.push(body[off:off + width].to_owned())
    off += width
  }
  out
}

///|
/// 选项记录携带的采样信息（来自 SAMPLING_INTERVAL /
/// SAMPLING_ALGORITHM 字段，可能在 scope 或选项字段中）。
pub struct SamplingInfo {
  interval : Int64
  algorithm : Int32
}

///|
/// 从一条选项记录中提取采样字段。字段顺序与模板声明一致：
/// 前 `scope_len` 字节为 scope 字段，之后为选项字段。
/// 未携带采样字段时返回 None。
pub fn sampling_from_options(
  template : TemplateRecord,
  record : Bytes,
) -> SamplingInfo? raise NetflowError {
  let mut interval : Int64? = None
  let mut algorithm : Int32? = None
  let r = WireReader::new(record)
  for f in template.fields {
    let raw = r.bytes(f.length)
    if f.enterprise != 0L {
      continue
    }
    if f.field_type == 34 && f.length >= 4 {
      let v = WireReader::new(raw)
      interval = Some(v.u32())
    } else if f.field_type == 35 && f.length >= 1 {
      let v = WireReader::new(raw)
      algorithm = Some(v.u8())
    }
  }
  match (interval, algorithm) {
    (Some(iv), Some(al)) => Some({ interval: iv, algorithm: al, })
    _ => None
  }
}

///|
/// v9 头转 JSON。
pub fn v9_header_json(h : V9Header) -> Json {
  {
    "version": h.version,
    "count": h.count,
    "sys_uptime_ms": h.sys_uptime_ms,
    "unix_secs": h.unix_secs,
    "sequence": h.sequence,
    "source_id": h.source_id,
  }
}

///|
/// 流集类别文本，供诊断输出。
pub fn flowset_kind_name(fs : FlowSet) -> String {
  match fs {
    Template(_) => "template"
    OptionsTemplate(_) => "options-template"
    Data(id, _body) => "data(\{id})"
  }
}

///|
/// 模板记录转多行文本（字段逐行），供诊断与 CLI 输出。
pub fn template_text(t : TemplateRecord) -> String {
  let buf = StringBuilder()
  buf.write_string(
    "template \{t.template_id}: \{t.fields.length()} field(s), scope \{t.scope_len}B, width \{template_width(t)}B",
  )
  for f in t.fields {
    buf.write_string("\n  \{describe_template_field(f)}")
  }
  buf.to_string()
}
