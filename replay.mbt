///|
/// 离线回放：把多个数据报按长度前缀封装成"捕获文件"，
/// 供离线分析、回归测试与基准使用。
///
/// 捕获格式：
/// - 魔数 9 字节："MOONFLOW1"
/// - 随后任意多个数据报，每个为 4 字节大端长度前缀 + 数据报字节
pub const CAPTURE_MAGIC : String = "MOONFLOW1"

///|
/// 捕获文件写出器。
pub struct CaptureWriter {
  buf : Buffer
}

///|
pub fn CaptureWriter::new() -> CaptureWriter {
  let w : CaptureWriter = { buf: Buffer::Buffer(capacity=1024), }
  w.buf.write_bytesview(@utf8.encode(CAPTURE_MAGIC)[:])
  w
}

///|
/// 追加一个数据报（4 字节大端长度前缀）。
pub fn CaptureWriter::add(self : CaptureWriter, datagram : Bytes) -> Unit {
  let len = datagram.length()
  self.buf.write_byte(
    Int64::to_int(len.to_int64() / 16777216L % 256L).to_byte(),
  )
  self.buf.write_byte(Int64::to_int(len.to_int64() / 65536L % 256L).to_byte())
  self.buf.write_byte(Int64::to_int(len.to_int64() / 256L % 256L).to_byte())
  self.buf.write_byte(Int64::to_int(len.to_int64() % 256L).to_byte())
  self.buf.write_bytesview(datagram[:])
}

///|
/// 完成写出。
pub fn CaptureWriter::finish(self : CaptureWriter) -> Bytes {
  self.buf.to_bytes()
}

///|
/// 回放结果。
pub struct ReplayResult {
  datagrams : Int32
  records : Int32
  malformed : Int32
  decoded : Array[FlowRecord]
}

///|
/// 逐数据报回放一个捕获文件。
pub fn replay_capture(
  bytes : Bytes,
  parser : Parser,
) -> ReplayResult raise NetflowError {
  guard bytes.length() >= CAPTURE_MAGIC.length() else {
    raise NetflowError::BadLength(CAPTURE_MAGIC.length(), bytes.length())
  }
  let magic = @utf8.decode(bytes[:CAPTURE_MAGIC.length()]) catch {
    _ => raise NetflowError::BadVersion(0)
  }
  guard magic == CAPTURE_MAGIC else { raise NetflowError::BadVersion(0) }
  let r = WireReader::new(bytes)
  r.skip(CAPTURE_MAGIC.length())
  let mut datagrams = 0
  let mut records = 0
  let decoded : Array[FlowRecord] = []
  while r.remaining() > 0 {
    guard r.remaining() >= 4 else {
      raise NetflowError::Truncated(
        r.consumed() + 4,
        r.consumed() + r.remaining(),
      )
    }
    let length = Int64::to_int(r.u32())
    let datagram = r.bytes(length)
    datagrams += 1
    let out = parser.feed(datagram)
    records += out.length()
    for rec in out {
      decoded.push(rec)
    }
  }
  { datagrams, records, malformed: parser.stats().malformed, decoded, }
}

///|
/// 回放一批数据报（不写捕获文件）。
pub fn replay_datagrams(
  datagrams : Array[Bytes],
  parser : Parser,
) -> ReplayResult {
  let mut records = 0
  let decoded : Array[FlowRecord] = []
  for d in datagrams {
    let out = parser.feed(d)
    records += out.length()
    for rec in out {
      decoded.push(rec)
    }
  }
  {
    datagrams: datagrams.length(),
    records,
    malformed: parser.stats().malformed,
    decoded,
  }
}

///|
/// 捕获文件拆分：返回全部数据报（不含魔数）。
/// 魔数不符或长度前缀越界时报错。
pub fn capture_datagrams(bytes : Bytes) -> Array[Bytes] raise NetflowError {
  guard bytes.length() >= CAPTURE_MAGIC.length() else {
    raise NetflowError::BadLength(CAPTURE_MAGIC.length(), bytes.length())
  }
  let magic = @utf8.decode(bytes[:CAPTURE_MAGIC.length()]) catch {
    _ => raise NetflowError::BadVersion(0)
  }
  guard magic == CAPTURE_MAGIC else { raise NetflowError::BadVersion(0) }
  let r = WireReader::new(bytes)
  r.skip(CAPTURE_MAGIC.length())
  let out : Array[Bytes] = []
  while r.remaining() > 0 {
    guard r.remaining() >= 4 else {
      raise NetflowError::Truncated(
        r.consumed() + 4,
        r.consumed() + r.remaining(),
      )
    }
    let length = Int64::to_int(r.u32())
    out.push(r.bytes(length))
  }
  out
}

///|
/// 回放结果转 JSON。
pub fn replay_result_json(result : ReplayResult) -> Json {
  {
    "datagrams": result.datagrams,
    "records": result.records,
    "malformed": result.malformed,
  }
}

///|
/// 捕获文件结构校验（魔数与长度前缀完整），不解析内容。
pub fn validate_capture(bytes : Bytes) -> Unit raise NetflowError {
  let _ = capture_datagrams(bytes)
}

///|
/// 捕获文件数据报数。
pub fn capture_datagram_count(bytes : Bytes) -> Int32 raise NetflowError {
  capture_datagrams(bytes).length()
}

///|
/// 逐数据报回放一个捕获文件，每处理一个数据报调用一次回调
/// （参数为序号与数据报字节）。回调可用于进度展示或旁路处理。
pub fn replay_capture_with(
  bytes : Bytes,
  parser : Parser,
  on_datagram : (Int32, Bytes) -> Unit,
) -> ReplayResult raise NetflowError {
  guard bytes.length() >= CAPTURE_MAGIC.length() else {
    raise NetflowError::BadLength(CAPTURE_MAGIC.length(), bytes.length())
  }
  let magic = @utf8.decode(bytes[:CAPTURE_MAGIC.length()]) catch {
    _ => raise NetflowError::BadVersion(0)
  }
  guard magic == CAPTURE_MAGIC else { raise NetflowError::BadVersion(0) }
  let r = WireReader::new(bytes)
  r.skip(CAPTURE_MAGIC.length())
  let mut datagrams = 0
  let mut records = 0
  let decoded : Array[FlowRecord] = []
  while r.remaining() > 0 {
    guard r.remaining() >= 4 else {
      raise NetflowError::Truncated(
        r.consumed() + 4,
        r.consumed() + r.remaining(),
      )
    }
    let length = Int64::to_int(r.u32())
    let datagram = r.bytes(length)
    on_datagram(datagrams, datagram)
    datagrams += 1
    let out = parser.feed(datagram)
    records += out.length()
    for rec in out {
      decoded.push(rec)
    }
  }
  { datagrams, records, malformed: parser.stats().malformed, decoded, }
}
