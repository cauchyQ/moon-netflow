///|
/// 模板缓存统计。
pub struct TemplateStats {
  templates : Int32
  hits : Int32
  misses : Int32
  redefinitions : Int32
  expirations : Int32
  evictions : Int32
  retransmissions : Int32
}

///|
/// v9 模板缓存。跟踪模板定义、超时、重传与逐出。
/// 数据流解码依赖本缓存；`expire` 由调用方按导出器超时策略驱动。
pub struct TemplateCache {
  entries : Map[Int32, TemplateRecord]
  expiry : Map[Int32, Int64]
  mut hits : Int32
  mut misses : Int32
  mut redefinitions : Int32
  mut expirations : Int32
  mut evictions : Int32
  mut retransmissions : Int32
  max_templates : Int32
  mut last_evicted_id : Int32
}

///|
pub fn TemplateCache::new(max_templates? : Int32) -> TemplateCache {
  {
    entries: Map([]),
    expiry: Map([]),
    hits: 0,
    misses: 0,
    redefinitions: 0,
    expirations: 0,
    evictions: 0,
    retransmissions: 0,
    max_templates: if max_templates is Some(m) && m > 0 {
      m
    } else {
      512
    },
    last_evicted_id: -1,
  }
}

///|
/// 注册（或重传）一个模板。未过期时：字段一致视为合法重传，
/// 刷新存活时间；字段不同报 `DuplicateTemplate`（RFC 要求使用中
/// 的模板不得变更）。超过容量上限时逐出最早过期的条目。
pub fn TemplateCache::register(
  self : TemplateCache,
  template : TemplateRecord,
  now_ms : Int64,
  ttl_ms : Int64,
) -> Unit raise NetflowError {
  match self.expiry.get(template.template_id) {
    Some(deadline) =>
      if deadline > now_ms {
        let existing = self.entries
          .get(template.template_id)
          .unwrap_or(template)
        if templates_equal(existing, template) {
          self.retransmissions += 1
          self.expiry[template.template_id] = now_ms + ttl_ms
          return
        }
        self.redefinitions += 1
        raise NetflowError::DuplicateTemplate(template.template_id)
      }
    None => ()
  }
  if self.entries.length() >= self.max_templates &&
    !self.entries.contains(template.template_id) {
    self.evict_oldest(now_ms)
  }
  self.entries[template.template_id] = template
  self.expiry[template.template_id] = now_ms + ttl_ms
}

///|
/// 逐出最早过期的一个模板（无论是否已过期）。
fn TemplateCache::evict_oldest(self : TemplateCache, now_ms : Int64) -> Unit {
  let mut oldest_id = -1
  let mut oldest_expiry = now_ms
  for id, _entry in self.entries {
    let deadline = self.expiry.get(id).unwrap_or(now_ms)
    if oldest_id < 0 || deadline < oldest_expiry {
      oldest_id = id
      oldest_expiry = deadline
    }
  }
  if oldest_id >= 0 {
    self.entries.remove(oldest_id)
    self.expiry.remove(oldest_id)
    self.evictions += 1
    self.last_evicted_id = oldest_id
  }
}

///|
/// 查找模板；命中与未命中计数。
pub fn TemplateCache::lookup(
  self : TemplateCache,
  id : Int32,
) -> TemplateRecord? {
  match self.entries.get(id) {
    Some(template) => {
      self.hits += 1
      Some(template)
    }
    None => {
      self.misses += 1
      None
    }
  }
}

///|
/// 清理已过期模板，返回清理数量。
pub fn TemplateCache::expire(self : TemplateCache, now_ms : Int64) -> Int32 {
  let expired : Array[Int32] = []
  for id, _entry in self.entries {
    let deadline = self.expiry.get(id).unwrap_or(now_ms)
    if deadline <= now_ms {
      expired.push(id)
    }
  }
  for id in expired {
    self.entries.remove(id)
    self.expiry.remove(id)
    self.expirations += 1
  }
  expired.length()
}

///|
/// 当前模板数。
pub fn TemplateCache::count(self : TemplateCache) -> Int32 {
  self.entries.length()
}

///|
/// 统计快照。
pub fn TemplateCache::stats(self : TemplateCache) -> TemplateStats {
  {
    templates: self.entries.length(),
    hits: self.hits,
    misses: self.misses,
    redefinitions: self.redefinitions,
    expirations: self.expirations,
    evictions: self.evictions,
    retransmissions: self.retransmissions,
  }
}

///|
/// 最近一次因容量逐出的模板 id；无逐出时为 -1。
pub fn TemplateCache::last_evicted(self : TemplateCache) -> Int32 {
  self.last_evicted_id
}

///|
/// 清理已过期模板，返回被清理的模板 id 列表（供审计）。
pub fn TemplateCache::expire_with_ids(
  self : TemplateCache,
  now_ms : Int64,
) -> Array[Int32] {
  let expired : Array[Int32] = []
  for id, _entry in self.entries {
    let deadline = self.expiry.get(id).unwrap_or(now_ms)
    if deadline <= now_ms {
      expired.push(id)
    }
  }
  for id in expired {
    self.entries.remove(id)
    self.expiry.remove(id)
    self.expirations += 1
  }
  expired.sort()
  expired
}

///|
/// 模板是否在缓存中（不改变命中/未命中计数）。
pub fn TemplateCache::contains(self : TemplateCache, id : Int32) -> Bool {
  self.entries.contains(id)
}

///|
/// 缓存中的模板 id 列表（升序）。
pub fn TemplateCache::known_ids(self : TemplateCache) -> Array[Int32] {
  let ids : Array[Int32] = []
  for id, _entry in self.entries {
    ids.push(id)
  }
  ids.sort()
  ids
}

///|
/// 模板剩余存活时间（毫秒）；已过期或不存在时为 0。
pub fn TemplateCache::remaining_ttl(
  self : TemplateCache,
  id : Int32,
  now_ms : Int64,
) -> Int64 {
  match self.expiry.get(id) {
    Some(deadline) => {
      let left = deadline - now_ms
      if left > 0L {
        left
      } else {
        0L
      }
    }
    None => 0L
  }
}

///|
/// 缓存容量使用率（0.0–1.0）。
pub fn TemplateCache::usage_ratio(self : TemplateCache) -> Double {
  if self.max_templates == 0 {
    0.0
  } else {
    self.entries.length().to_double() / self.max_templates.to_double()
  }
}

///|
/// 模板记录的单行摘要：id、字段数、scope 宽度、总宽。
pub fn template_summary(t : TemplateRecord) -> String {
  "template \{t.template_id}: \{t.fields.length()} field(s), scope \{t.scope_len}B, width \{template_width(t)}B"
}
