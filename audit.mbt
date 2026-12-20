///|
/// 采集过程中的诊断事件，供调用方排查模板生命周期与数据质量。
#derive(Debug)
pub enum AuditEvent {
  /// 定义了一个模板：模板 id 与字段数。
  TemplateDefined(Int32, Int32)
  /// 序号缺口：期望值与实际值。
  SequenceGap(Int64, Int64)
  /// 数据流引用了未知模板。
  MissingTemplate(Int32)
  /// 畸形数据报的简要描述。
  Malformed(String)
  /// 模板到期被清理。
  TemplateExpired(Int32)
  /// 模板因缓存容量被逐出。
  TemplateEvicted(Int32)
  /// 序号回退（导出器重启或重置）：旧值与新值。
  SequenceReset(Int64, Int64)
  /// 未过期模板被重新定义（字段与已有定义不同）。
  TemplateConflict(Int32)
  /// 选项数据流携带的采样信息更新。
  SamplingUpdated(Int64, Int32)
}

///|
/// 审计事件日志。环形缓冲之外的策略（持久化、告警）由调用方决定。
pub struct AuditLog {
  events : Array[AuditEvent]
}

///|
pub fn AuditLog::new() -> AuditLog {
  { events: [], }
}

///|
/// 追加一条事件。
pub fn AuditLog::add(self : AuditLog, event : AuditEvent) -> Unit {
  self.events.push(event)
}

///|
/// 事件副本。
pub fn AuditLog::events(self : AuditLog) -> Array[AuditEvent] {
  let copy : Array[AuditEvent] = []
  for e in self.events {
    copy.push(e)
  }
  copy
}

///|
/// 事件总数。
pub fn AuditLog::count(self : AuditLog) -> Int32 {
  self.events.length()
}

///|
/// 清空日志。
pub fn AuditLog::clear(self : AuditLog) -> Unit {
  self.events.clear()
}

///|
/// 事件转单行文本。
pub fn format_event(event : AuditEvent) -> String {
  match event {
    TemplateDefined(id, fields) =>
      "template \{id} defined with \{fields} field(s)"
    SequenceGap(expect, actual) =>
      "sequence gap: expected \{expect}, got \{actual}"
    MissingTemplate(id) => "data flowset references unknown template \{id}"
    Malformed(reason) => "malformed: \{reason}"
    TemplateExpired(id) => "template \{id} expired"
    TemplateEvicted(id) => "template \{id} evicted (cache full)"
    SequenceReset(old_value, new_value) =>
      "sequence reset: \{old_value} -> \{new_value} (exporter restart?)"
    TemplateConflict(id) => "template \{id} redefined before expiry (conflict)"
    SamplingUpdated(interval, algorithm) =>
      "sampling updated: interval \{interval}, algorithm \{algorithm}"
  }
}

///|
/// 审计事件分类计数。
pub struct AuditSummary {
  mut templates_defined : Int32
  mut sequence_gaps : Int32
  mut sequence_resets : Int32
  mut missing_templates : Int32
  mut malformed : Int32
  mut expired : Int32
  mut evicted : Int32
  mut conflicts : Int32
  mut sampling_updates : Int32
}

///|
/// 事件数组按类别计数汇总。
pub fn summarize_events(events : Array[AuditEvent]) -> AuditSummary {
  let s : AuditSummary = {
    templates_defined: 0,
    sequence_gaps: 0,
    sequence_resets: 0,
    missing_templates: 0,
    malformed: 0,
    expired: 0,
    evicted: 0,
    conflicts: 0,
    sampling_updates: 0,
  }
  for e in events {
    match e {
      TemplateDefined(_, _) => s.templates_defined += 1
      SequenceGap(_, _) => s.sequence_gaps += 1
      SequenceReset(_, _) => s.sequence_resets += 1
      MissingTemplate(_) => s.missing_templates += 1
      Malformed(_) => s.malformed += 1
      TemplateExpired(_) => s.expired += 1
      TemplateEvicted(_) => s.evicted += 1
      TemplateConflict(_) => s.conflicts += 1
      SamplingUpdated(_, _) => s.sampling_updates += 1
    }
  }
  s
}

///|
/// 事件摘要转 JSON。
pub fn audit_summary_json(s : AuditSummary) -> Json {
  {
    "templates_defined": s.templates_defined,
    "sequence_gaps": s.sequence_gaps,
    "sequence_resets": s.sequence_resets,
    "missing_templates": s.missing_templates,
    "malformed": s.malformed,
    "expired": s.expired,
    "evicted": s.evicted,
    "conflicts": s.conflicts,
    "sampling_updates": s.sampling_updates,
  }
}

///|
/// 事件数组转 JSON 行文本。
pub fn events_json_lines(events : Array[AuditEvent]) -> String {
  let buf = StringBuilder()
  for e in events {
    buf.write_string(format_event(e))
    buf.write_char('\n')
  }
  buf.to_string()
}
