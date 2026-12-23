#!/usr/bin/env python3
"""Independent NetFlow v5/v9 decoder for cross-checking MoonNetFlow output.

The oracle is deliberately written against the Cisco v5 layout and RFC 3954
only; it shares no code with the MoonBit implementation.

Usage:
  oracle.py decode FILE
      Decode a single v5 datagram file, print one JSON line for the header
      and one per record (same field names as the MoonBit CLI).

  oracle.py check FILE CLI_JSON
      Decode a v5 datagram, load the JSON lines produced by the MoonBit CLI
      (`moon run --target js cmd/main -- parse FILE`), compare each flow
      record field by field (the v5 header itself is exercised indirectly via
      record count and the uptime-derived first_ms/last_ms fields).

  oracle.py check-capture CAPTURE CLI_JSON
      Decode a MOONFLOW1 capture file (v9 template/data flowsets) and compare
      every flow record against the MoonBit CLI output
      (`moon run cmd/main -- replay FILE --records`).
      Options templates/data and sampling are applied but not compared.

Exits 0 when identical, 1 on any difference, 2 on usage errors.
"""

import json
import socket
import struct
import sys

HEADER5 = struct.Struct(">HHIIIIBBH")
RECORD5 = struct.Struct(">IIIHHIIIIHHBBBBHHBBH")
HEADER9 = struct.Struct(">HHIIII")
MAGIC = b"MOONFLOW1"

# v9 字段字典：类型码 → (名称, 固定宽度, 0 表示变长)
FIELDS = {
    1: ("IN_BYTES", 4), 2: ("IN_PKTS", 4), 4: ("PROTOCOL", 1),
    5: ("SRC_TOS", 1), 6: ("TCP_FLAGS", 1), 7: ("L4_SRC_PORT", 2),
    8: ("IPV4_SRC_ADDR", 4), 9: ("SRC_MASK", 1), 10: ("INPUT_SNMP", 2),
    11: ("L4_DST_PORT", 2), 12: ("IPV4_DST_ADDR", 4), 13: ("DST_MASK", 1),
    14: ("OUTPUT_SNMP", 2), 15: ("IPV4_NEXT_HOP", 4), 16: ("SRC_AS", 2),
    17: ("DST_AS", 2), 21: ("LAST_SWITCHED", 4), 22: ("FIRST_SWITCHED", 4),
    27: ("IPV6_SRC_ADDR", 16), 28: ("IPV6_DST_ADDR", 16),
    34: ("SAMPLING_INTERVAL", 4), 35: ("SAMPLING_ALGORITHM", 1),
    48: ("FLOW_SAMPLER_ID", 1), 62: ("IPV6_NEXT_HOP", 16),
    225: ("POST_NAT_SRC_IPV4_ADDR", 4), 226: ("POST_NAT_DST_IPV4_ADDR", 4),
    240: ("POST_NAT_SRC_PORT", 2), 241: ("POST_NAT_DST_PORT", 2),
}


def ipv4_text(raw):
    return socket.inet_ntoa(raw)


def ipv6_text(raw):
    return socket.inet_ntop(socket.AF_INET6, raw)


def empty_record():
    return {
        "src_addr": "0.0.0.0", "dst_addr": "0.0.0.0", "next_hop": "0.0.0.0",
        "input_if": 0, "output_if": 0, "packets": 0, "octets": 0,
        "first_ms": 0, "last_ms": 0, "src_port": 0, "dst_port": 0,
        "tcp_flags": 0, "protocol": 0, "tos": 0, "src_as": 0, "dst_as": 0,
        "src_mask": 0, "dst_mask": 0,
    }


def decode_v5(path):
    with open(path, "rb") as f:
        data = f.read()
    if len(data) < 24:
        raise ValueError(f"truncated header: {len(data)} < 24")
    version, count = HEADER5.unpack(data[:24])[0:2]
    if version != 5:
        raise ValueError(f"bad version {version}")
    if count > 30:
        raise ValueError(f"bad count {count}")
    need = 24 + count * 48
    if len(data) != need:
        raise ValueError(f"length mismatch: need {need}, have {len(data)}")
    hf = HEADER5.unpack(data[:24])
    header = {
        "version": hf[0], "count": hf[1], "sys_uptime_ms": hf[2],
        "unix_secs": hf[3], "unix_nsecs": hf[4], "flow_sequence": hf[5],
        "engine_type": hf[6], "engine_id": hf[7], "sampling_raw": hf[8],
    }
    records = []
    for off in range(24, need, 48):
        f = RECORD5.unpack(data[off:off + 48])
        records.append({
            "src_addr": socket.inet_ntoa(struct.pack(">I", f[0])),
            "dst_addr": socket.inet_ntoa(struct.pack(">I", f[1])),
            "next_hop": socket.inet_ntoa(struct.pack(">I", f[2])),
            "input_if": f[3], "output_if": f[4],
            "packets": f[5], "octets": f[6],
            "first_ms": f[7], "last_ms": f[8],
            "src_port": f[9], "dst_port": f[10],
            "tcp_flags": f[12], "protocol": f[13], "tos": f[14],
            "src_as": f[15], "dst_as": f[16],
            "src_mask": f[17], "dst_mask": f[18],
        })
    return header, records


class V9Decoder:
    """模板缓存 + 数据流解码（与 MoonBit 端相同语义的最小实现）。"""

    def __init__(self):
        self.templates = {}

    def parse_template_flowset(self, body):
        off = 0
        while off + 4 <= len(body):
            template_id = struct.unpack(">H", body[off:off + 2])[0]
            field_count = struct.unpack(">H", body[off + 2:off + 4])[0]
            off += 4
            fields = []
            for _ in range(field_count):
                raw_type, length = struct.unpack(">HH", body[off:off + 4])
                off += 4
                enterprise = 0
                if raw_type & 0x8000:
                    enterprise = struct.unpack(">I", body[off:off + 4])[0]
                    off += 4
                fields.append((raw_type & 0x7FFF, length, enterprise))
            self.templates[template_id] = (0, fields)

    def parse_options_template_flowset(self, body):
        off = 0
        while off + 6 <= len(body):
            template_id = struct.unpack(">H", body[off:off + 2])[0]
            scope_len = struct.unpack(">H", body[off + 2:off + 4])[0]
            option_len = struct.unpack(">H", body[off + 4:off + 6])[0]
            off += 6
            fields = []
            want = scope_len + option_len
            got = 0
            while got < want:
                raw_type, length = struct.unpack(">HH", body[off:off + 4])
                off += 4
                enterprise = 0
                if raw_type & 0x8000:
                    enterprise = struct.unpack(">I", body[off:off + 4])[0]
                    off += 4
                fields.append((raw_type & 0x7FFF, length, enterprise))
                got += length
            self.templates[template_id] = (scope_len, fields)

    def decode_records(self, template_id, body):
        if template_id not in self.templates:
            return []
        scope_len, fields = self.templates[template_id]
        if scope_len > 0:
            return []  # 选项数据不产出流记录
        width = sum(f[1] for f in fields)
        if width == 0 or len(body) % width != 0:
            raise ValueError(f"bad record width {width} vs body {len(body)}")
        out = []
        off = 0
        while off < len(body):
            rec = empty_record()
            for field_type, length, enterprise in fields:
                raw = body[off:off + length]
                off += length
                self.apply(rec, field_type, raw)
            out.append(rec)
        return out

    def apply(self, rec, field_type, raw):
        if field_type in FIELDS:
            _name, fixed = FIELDS[field_type]
        else:
            return
        num = int.from_bytes(raw, "big")
        if field_type == 1:
            rec["octets"] = num
        elif field_type == 2:
            rec["packets"] = num
        elif field_type == 4:
            rec["protocol"] = num
        elif field_type == 5:
            rec["tos"] = num
        elif field_type == 6:
            rec["tcp_flags"] = num
        elif field_type == 7:
            rec["src_port"] = num
        elif field_type == 9:
            rec["src_mask"] = num
        elif field_type == 10:
            rec["input_if"] = num
        elif field_type == 11:
            rec["dst_port"] = num
        elif field_type == 13:
            rec["dst_mask"] = num
        elif field_type == 14:
            rec["output_if"] = num
        elif field_type == 16:
            rec["src_as"] = num
        elif field_type == 17:
            rec["dst_as"] = num
        elif field_type == 21:
            rec["last_ms"] = num
        elif field_type == 22:
            rec["first_ms"] = num
        elif field_type == 240:
            rec["src_port"] = num
        elif field_type == 241:
            rec["dst_port"] = num
        elif field_type == 8:
            rec["src_addr"] = ipv4_text(raw)
        elif field_type == 12:
            rec["dst_addr"] = ipv4_text(raw)
        elif field_type == 15:
            rec["next_hop"] = ipv4_text(raw)
        elif field_type == 225:
            rec["src_addr"] = ipv4_text(raw)
        elif field_type == 226:
            rec["dst_addr"] = ipv4_text(raw)
        elif field_type == 27:
            rec["src_addr"] = ipv6_text(raw)
        elif field_type == 28:
            rec["dst_addr"] = ipv6_text(raw)
        elif field_type == 62:
            rec["next_hop"] = ipv6_text(raw)

    def feed(self, datagram):
        records = []
        if len(datagram) < 20:
            return records
        version, count = HEADER9.unpack(datagram[:20])[0:2]
        if version != 9:
            return records
        off = 20
        for _ in range(count):
            flowset_id, length = struct.unpack(">HH", datagram[off:off + 4])
            off += 4
            body = datagram[off:off + length - 4]
            off += length - 4
            if flowset_id == 0:
                self.parse_template_flowset(body)
            elif flowset_id == 1:
                self.parse_options_template_flowset(body)
            elif flowset_id >= 256:
                records.extend(self.decode_records(flowset_id, body))
        return records


def decode_capture(path):
    with open(path, "rb") as f:
        data = f.read()
    if not data.startswith(MAGIC):
        raise ValueError("bad capture magic")
    off = len(MAGIC)
    decoder = V9Decoder()
    records = []
    while off < len(data):
        length = struct.unpack(">I", data[off:off + 4])[0]
        off += 4
        datagram = data[off:off + length]
        off += length
        records.extend(decoder.feed(datagram))
    return records


def main():
    if len(sys.argv) < 3:
        print("usage: oracle.py decode FILE | check FILE CLI_JSON | check-capture CAPTURE CLI_JSON",
              file=sys.stderr)
        return 2
    cmd, path = sys.argv[1], sys.argv[2]
    if cmd == "decode":
        header, records = decode_v5(path)
        print(json.dumps(header, sort_keys=True))
        for rec in records:
            print(json.dumps(rec, sort_keys=True))
        return 0
    if cmd == "check":
        header, records = decode_v5(path)
        with open(sys.argv[3], encoding="utf-8") as f:
            lines = [json.loads(l) for l in f if l.strip()]
        if len(lines) != len(records):
            print(f"line count mismatch: oracle {len(records)}, cli {len(lines)}")
            return 1
        for i, (a, b) in enumerate(zip(records, lines)):
            if a != b:
                print(f"record {i} mismatch")
                print("  oracle:", json.dumps(a, sort_keys=True))
                print("  cli   :", json.dumps(b, sort_keys=True))
                return 1
        print(f"ok: {len(records)} v5 records match field by field")
        return 0
    if cmd == "check-capture":
        records = decode_capture(path)
        with open(sys.argv[3], encoding="utf-8") as f:
            lines = [json.loads(l) for l in f if l.strip()]
        if len(lines) != len(records):
            print(f"record count mismatch: oracle {len(records)}, cli {len(lines)}")
            return 1
        for i, (a, b) in enumerate(zip(records, lines)):
            if a != b:
                print(f"record {i} mismatch")
                print("  oracle:", json.dumps(a, sort_keys=True))
                print("  cli   :", json.dumps(b, sort_keys=True))
                return 1
        print(f"ok: {len(records)} v9 records match field by field")
        return 0
    print(f"unknown command {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main())
