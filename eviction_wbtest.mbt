///|
test "retransmission refreshes expiry before bounded cache eviction" {
  let cache = TemplateCache::new(max_templates=2)
  let other = TemplateCache::new(max_templates=2)
  let record = (id : Int32) => TemplateRecord::{
    template_id: id,
    scope_len: 0,
    fields: [{ field_type: 8, length: 4, enterprise: 0L, }],
  }
  other.register(record(257), 0L, 100L)
  cache.register(record(256), 0L, 10L)
  cache.register(record(257), 1L, 10L)
  cache.register(record(256), 2L, 10L)
  cache.register(record(258), 3L, 10L)
  assert_eq(cache.last_evicted(), 257)
  assert_eq(cache.count(), 2)
  assert_true(other.contains(257))
  assert_eq(cache.expire(12L), 1)
  assert_true(cache.contains(258))
}
