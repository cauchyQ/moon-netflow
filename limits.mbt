///|
/// 解析与采集的资源上限，防止畸形或恶意数据报耗尽内存。
pub struct Limits {
  /// 单个数据报最大字节数。
  datagram : Int32
  /// 单个模板最大字段数。
  template_fields : Int32
  /// 模板缓存最大条目数。
  templates : Int32
  /// 单个数据报最大流集数。
  flowsets : Int32
  /// 模板声明字段宽度上限。
  field_length : Int32
}

///|
/// 默认上限：数据报 65536 字节、模板 128 字段、缓存 512 模板、
/// 64 流集、字段宽度 65535 字节。
pub fn Limits::default() -> Limits {
  {
    datagram: 65536,
    template_fields: 128,
    templates: 512,
    flowsets: 64,
    field_length: 65535,
  }
}

///|
/// 校验数据报总体大小。
pub fn Limits::validate_datagram(
  self : Limits,
  datagram : Bytes,
) -> Unit raise NetflowError {
  guard datagram.length() <= self.datagram else {
    raise NetflowError::BadLength(self.datagram, datagram.length())
  }
}

///|
/// 校验模板声明：字段数与单个字段宽度。
pub fn Limits::validate_template(
  self : Limits,
  template : TemplateRecord,
) -> Unit raise NetflowError {
  guard template.fields.length() <= self.template_fields else {
    raise NetflowError::FieldCountTooMany(template.fields.length())
  }
  for f in template.fields {
    guard f.length <= self.field_length else {
      raise NetflowError::BadFieldLength(f.field_type, f.length)
    }
  }
}

///|
/// 严格上限：小数据报/小模板数，适合嵌入式场景与恶意输入测试。
pub fn Limits::strict() -> Limits {
  {
    datagram: 8192,
    template_fields: 64,
    templates: 64,
    flowsets: 32,
    field_length: 4096,
  }
}

///|
/// 宽松上限：贴近协议理论最大值，适合真实采集。
pub fn Limits::lenient() -> Limits {
  {
    datagram: 65536,
    template_fields: 1024,
    templates: 4096,
    flowsets: 1024,
    field_length: 65535,
  }
}

///|
/// 校验 v9 帧：流集数、模板字段数与单字段宽度均不超限。
pub fn Limits::validate_v9_frames(
  self : Limits,
  frames : V9Frames,
) -> Unit raise NetflowError {
  guard frames.flowsets.length() <= self.flowsets else {
    raise NetflowError::BadCount(frames.flowsets.length())
  }
  for fs in frames.flowsets {
    match fs {
      Template(templates) | OptionsTemplate(templates) =>
        for t in templates {
          self.validate_template(t)
        }
      Data(_, _) => ()
    }
  }
}

///|
/// 校验数据流集长度：必须是模板宽度的整数倍。
pub fn Limits::validate_data_flowset(
  self : Limits,
  template : TemplateRecord,
  body : Bytes,
) -> Unit raise NetflowError {
  let width = template_width(template)
  guard width > 0 else { raise NetflowError::BadFieldLength(0, 0) }
  guard width <= self.field_length else {
    raise NetflowError::BadFieldLength(0, width)
  }
  guard body.length() % width == 0 else {
    raise NetflowError::BadFlowSetLength(body.length(), body.length() % width)
  }
}

///|
/// 上限转 JSON。
pub fn limits_json(limits : Limits) -> Json {
  let self = limits
  {
    "datagram": self.datagram,
    "template_fields": self.template_fields,
    "templates": self.templates,
    "flowsets": self.flowsets,
    "field_length": self.field_length,
  }
}

///|
/// 上限转单行文本。
pub fn Limits::describe(self : Limits) -> String {
  "datagram<=\{self.datagram}B, fields<=\{self.template_fields}, " +
  "templates<=\{self.templates}, flowsets<=\{self.flowsets}, " +
  "field_len<=\{self.field_length}B"
}
