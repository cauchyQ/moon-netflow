///|
/// 大端字节读取器，带边界检查。NetFlow 所有多字节字段均为网络字节序。
priv struct WireReader {
  data : Bytes
  mut pos : Int32
}

///|
fn WireReader::new(data : Bytes) -> WireReader {
  { data, pos: 0, }
}

///|
/// 读取一个无符号字节。
fn WireReader::u8(self : WireReader) -> Int32 raise NetflowError {
  guard self.pos < self.data.length() else {
    raise NetflowError::Truncated(self.pos + 1, self.data.length())
  }
  let v = Byte::to_int(self.data[self.pos])
  self.pos += 1
  v
}

///|
/// 读取两个字节的大端无符号整数。
fn WireReader::u16(self : WireReader) -> Int32 raise NetflowError {
  guard self.pos + 2 <= self.data.length() else {
    raise NetflowError::Truncated(self.pos + 2, self.data.length())
  }
  let v = Byte::to_int(self.data[self.pos]) * 256 +
    Byte::to_int(self.data[self.pos + 1])
  self.pos += 2
  v
}

///|
/// 读取四个字节的大端无符号整数（Int64 承载）。
fn WireReader::u32(self : WireReader) -> Int64 raise NetflowError {
  guard self.pos + 4 <= self.data.length() else {
    raise NetflowError::Truncated(self.pos + 4, self.data.length())
  }
  let v = Byte::to_int64(self.data[self.pos]) * 16777216L +
    Byte::to_int64(self.data[self.pos + 1]) * 65536L +
    Byte::to_int64(self.data[self.pos + 2]) * 256L +
    Byte::to_int64(self.data[self.pos + 3])
  self.pos += 4
  v
}

///|
/// 剩余未读字节数。
fn WireReader::remaining(self : WireReader) -> Int32 {
  self.data.length() - self.pos
}

///|
/// 已读取字节数。
fn WireReader::consumed(self : WireReader) -> Int32 {
  self.pos
}

///|
/// 跳过 n 字节。
fn WireReader::skip(self : WireReader, n : Int32) -> Unit raise NetflowError {
  guard self.pos + n <= self.data.length() else {
    raise NetflowError::Truncated(self.pos + n, self.data.length())
  }
  self.pos += n
}

///|
/// 读取 n 字节的原始副本。
fn WireReader::bytes(self : WireReader, n : Int32) -> Bytes raise NetflowError {
  guard n >= 0 && self.pos + n <= self.data.length() else {
    raise NetflowError::Truncated(self.pos + n, self.data.length())
  }
  let buf = Buffer::Buffer(capacity=n)
  for i in 0..<n {
    buf.write_byte(self.data[self.pos + i])
  }
  self.pos += n
  buf.to_bytes()
}

///|
/// 大端字节写出器，用于合成数据报（编码器与测试向量）。
priv struct WireWriter {
  buf : Buffer
}

///|
fn WireWriter::new() -> WireWriter {
  { buf: Buffer::Buffer(capacity=64), }
}

///|
/// 写一个无符号字节。
fn WireWriter::u8(self : WireWriter, v : Int32) -> Unit {
  self.buf.write_byte((v & 0xff).to_byte())
}

///|
/// 写两字节大端无符号整数。
fn WireWriter::u16(self : WireWriter, v : Int32) -> Unit {
  self.u8(v / 256 % 256)
  self.u8(v % 256)
}

///|
/// 写四字节大端无符号整数。
fn WireWriter::u32(self : WireWriter, v : Int64) -> Unit {
  self.u8(Int64::to_int(v / 16777216L % 256L))
  self.u8(Int64::to_int(v / 65536L % 256L))
  self.u8(Int64::to_int(v / 256L % 256L))
  self.u8(Int64::to_int(v % 256L))
}

///|
/// 写八字节大端无符号整数。
fn WireWriter::u64(self : WireWriter, v : Int64) -> Unit {
  self.u32(v / 4294967296L)
  self.u32(v % 4294967296L)
}

///|
/// 追加原始字节。
fn WireWriter::bytes(self : WireWriter, data : Bytes) -> Unit {
  self.buf.write_bytesview(data[:])
}

///|
/// 取出已写内容。
fn WireWriter::finish(self : WireWriter) -> Bytes {
  self.buf.to_bytes()
}

///|
/// 把若干字节片拼接成一个数据报。
fn concat(parts : Array[Bytes]) -> Bytes {
  let total = parts.fold(init=0, fn(acc, p) { acc + p.length() })
  let buf = Buffer::Buffer(capacity=total)
  for p in parts {
    buf.write_bytesview(p[:])
  }
  buf.to_bytes()
}

///|
/// 原始字节转小写十六进制文本（无分隔符）。
pub fn hex_text(raw : Bytes) -> String {
  let buf = StringBuilder()
  for b in raw {
    let v = Byte::to_int(b)
    buf.write_string(if v >= 16 { hex4(v) } else { "0\{hex4(v)}" })
  }
  buf.to_string()
}

///|
/// 十六进制文本转字节（忽略空白与分隔符）。非法字符返回 None。
pub fn parse_hex(text : String) -> Bytes? {
  let buf = Buffer::Buffer(capacity=text.length() / 2)
  let mut hi = -1
  for ch in text {
    if ch == ' ' || ch == '\n' || ch == '\t' || ch == ':' || ch == '-' {
      continue
    }
    let d = hex_digit(ch)
    guard d >= 0 else { return None }
    if hi < 0 {
      hi = d
    } else {
      buf.write_byte((hi * 16 + d).to_byte())
      hi = -1
    }
  }
  guard hi < 0 else { return None }
  Some(buf.to_bytes())
}

///|
/// 十六进制字符值；非法字符返回 -1。
fn hex_digit(ch : Char) -> Int32 {
  let code = Char::to_int(ch)
  if code >= 48 && code <= 57 {
    code - 48
  } else if code >= 97 && code <= 102 {
    code - 87
  } else if code >= 65 && code <= 70 {
    code - 55
  } else {
    -1
  }
}

///|
/// 数据报 hexdump：每行 16 字节，格式为
/// `0000  xx xx xx xx ...  |ascii|`。
pub fn hexdump(bytes : Bytes) -> String {
  let buf = StringBuilder()
  let mut off = 0
  while off < bytes.length() {
    let width = if bytes.length() - off < 16 {
      bytes.length() - off
    } else {
      16
    }
    buf.write_string("\{pad4(hex4(off))}  ")
    for i in 0..<16 {
      if i < width {
        let v = Byte::to_int(bytes[off + i])
        buf.write_string(if v >= 16 { hex4(v) } else { "0\{hex4(v)}" })
      } else {
        buf.write_string("  ")
      }
      buf.write_char(' ')
    }
    buf.write_string(" |")
    for i in 0..<width {
      let v = Byte::to_int(bytes[off + i])
      buf.write_char(
        if v >= 32 && v < 127 {
          Int32::unsafe_to_char(v)
        } else {
          '.'
        },
      )
    }
    buf.write_string("|\n")
    off += 16
  }
  buf.to_string()
}

///|
/// 十六进制文本转大写（带 0x 前缀，字节组以空格分隔），
/// 供测试向量注释使用。
pub fn hex_uppercase(raw : Bytes) -> String {
  let parts : Array[String] = []
  for b in raw {
    let v = Byte::to_int(b)
    parts.push(upper_hex(if v >= 16 { hex4(v) } else { "0\{hex4(v)}" }))
  }
  parts.join(" ")
}

///|
/// 小写十六进制文本转大写。
fn upper_hex(text : String) -> String {
  let buf = StringBuilder()
  for ch in text {
    if ch >= 'a' && ch <= 'f' {
      buf.write_char(Int32::unsafe_to_char(Char::to_int(ch) - 32))
    } else {
      buf.write_char(ch)
    }
  }
  buf.to_string()
}

///|
/// 十六进制文本补足 4 位（左补零）。
fn pad4(text : String) -> String {
  if text.length() >= 4 {
    return text
  }
  let buf = StringBuilder()
  for _ in 0..<(4 - text.length()) {
    buf.write_char('0')
  }
  buf.write_string(text)
  buf.to_string()
}

///|
/// 把若干字节片拼接成一个数据报（配合 `encode_v9_*` / `encode_v5`
/// 构造完整数据报）。
pub fn concat_datagrams(parts : Array[Bytes]) -> Bytes {
  concat(parts)
}
