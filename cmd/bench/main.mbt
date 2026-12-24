///|
/// 固定工作负载基准：v9 重传回放、v5 批量解析、报告聚合与
/// IPv6 场景解码。输出每条工作负载的耗时为 JSON，计时不含
/// 随机生成与格式化输出。

///|
/// js 后端用 performance.now() 计时（毫秒）。
#cfg(target="js")
extern "js" fn now_ms() -> Double =
  #| () => performance.now()

///|
/// native 后端占位时钟（本地无 C 编译器时基准只在 js 后端运行）。
#cfg(target="native")
fn now_ms() -> Double {
  0.0
}

///|
/// 工作负载结果。
pub struct Workload {
  name : String
  ms : Double
  datagrams : Int32
  records : Int32
  malformed : Int32
}

///|
fn main {
  let results : Array[Workload] = []

  // 1. v9 模板重传：10000 条记录回放
  let retransmit = @netflow.template_retransmit_v9(42L, 10000)
  let parser1 = @netflow.Parser::new()
  let start1 = now_ms()
  let mut records1 = 0
  let mut datagrams1 = 0
  for d in retransmit.datagrams {
    datagrams1 += 1
    records1 += parser1.feed(d).length()
  }
  let elapsed1 = now_ms() - start1
  let stats1 = parser1.stats()
  results.push({
    name: "v9-retransmit-replay",
    ms: elapsed1,
    datagrams: datagrams1,
    records: records1,
    malformed: stats1.malformed,
  })

  // 2. v5 稳定流量：10000 条记录批量解析
  let v5scenario = @netflow.stable_v5(7L, 10000)
  let parser2 = @netflow.Parser::new()
  let start2 = now_ms()
  let mut records2 = 0
  let mut datagrams2 = 0
  for d in v5scenario.datagrams {
    datagrams2 += 1
    records2 += parser2.feed(d).length()
  }
  let elapsed2 = now_ms() - start2
  let stats2 = parser2.stats()
  results.push({
    name: "v5-batch-parse",
    ms: elapsed2,
    datagrams: datagrams2,
    records: records2,
    malformed: stats2.malformed,
  })

  // 3. 报告聚合：对 10000 条记录做 Top-N + 协议分布 + 时间桶
  let v9scenario = @netflow.stable_v9(42L, 10000)
  let parser3 = @netflow.Parser::new()
  let decoded = @netflow.replay_datagrams(v9scenario.datagrams, parser3).decoded
  let start3 = now_ms()
  let top = @netflow.top_by_octets(decoded, 10)
  let protos = @netflow.protocol_distribution(decoded)
  let buckets = @netflow.bucket_by_time(decoded, 100L)
  let hist = @netflow.flow_size_histogram(decoded, [
    100L, 1000L, 10000L, 100000L,
  ])
  let elapsed3 = now_ms() - start3
  results.push({
    name: "report-aggregation",
    ms: elapsed3,
    datagrams: v9scenario.datagrams.length(),
    records: top.length() + protos.length() + buckets.length() + hist.length(),
    malformed: parser3.stats().malformed,
  })

  // 4. IPv6 场景解码：5000 条记录
  let v6scenario = @netflow.ipv6_v9(11L, 5000)
  let parser4 = @netflow.Parser::new()
  let start4 = now_ms()
  let mut records4 = 0
  let mut datagrams4 = 0
  for d in v6scenario.datagrams {
    datagrams4 += 1
    records4 += parser4.feed(d).length()
  }
  let elapsed4 = now_ms() - start4
  let stats4 = parser4.stats()
  results.push({
    name: "ipv6-v9-decode",
    ms: elapsed4,
    datagrams: datagrams4,
    records: records4,
    malformed: stats4.malformed,
  })

  let arr : Array[Json] = []
  for w in results {
    arr.push({
      "workload": w.name,
      "ms": (w.ms * 10.0).to_int().to_double() / 10.0,
      "datagrams": w.datagrams,
      "records": w.records,
      "malformed": w.malformed,
    })
  }
  println(Json(arr).stringify())
}
