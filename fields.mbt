///|
/// v9 字段值的类别，决定解码时的读取方式。
pub enum FieldKind {
  U8
  U16
  U32
  U64
  Ipv4
  Ipv6
  Mac
  /// 变长字符串，宽度由模板声明。
  VarString
  /// 变长原始字节，宽度由模板声明。
  Raw
}

///|
/// v9 字段字典条目：名称、固定宽度（变长字段为 0）与类别。
pub struct FieldSpec {
  name : String
  length : Int32
  kind : FieldKind
}

///|
pub fn FieldSpec::new(
  name : String,
  length : Int32,
  kind : FieldKind,
) -> FieldSpec {
  { name, length, kind, }
}

///|
/// 类别转简短文本，供诊断报告使用。
pub fn field_kind_name(kind : FieldKind) -> String {
  match kind {
    U8 => "u8"
    U16 => "u16"
    U32 => "u32"
    U64 => "u64"
    Ipv4 => "ipv4"
    Ipv6 => "ipv6"
    Mac => "mac"
    VarString => "var-string"
    Raw => "raw"
  }
}

///|
/// 查找 IANA v9 字段类型码的字典条目。来源：RFC 3954 第 8 节
/// 与 IANA IPFIX 信息元素注册表；仅收录流监控常用子集，
/// 未收录的类型由解码器以原始字节保留。
pub fn field_spec(field_type : Int32) -> FieldSpec? {
  match field_type {
    1 => Some(FieldSpec::new("IN_BYTES", 4, U32))
    2 => Some(FieldSpec::new("IN_PKTS", 4, U32))
    3 => Some(FieldSpec::new("FLOWS", 4, U32))
    4 => Some(FieldSpec::new("PROTOCOL", 1, U8))
    5 => Some(FieldSpec::new("SRC_TOS", 1, U8))
    6 => Some(FieldSpec::new("TCP_FLAGS", 1, U8))
    7 => Some(FieldSpec::new("L4_SRC_PORT", 2, U16))
    8 => Some(FieldSpec::new("IPV4_SRC_ADDR", 4, Ipv4))
    9 => Some(FieldSpec::new("SRC_MASK", 1, U8))
    10 => Some(FieldSpec::new("INPUT_SNMP", 2, U16))
    11 => Some(FieldSpec::new("L4_DST_PORT", 2, U16))
    12 => Some(FieldSpec::new("IPV4_DST_ADDR", 4, Ipv4))
    13 => Some(FieldSpec::new("DST_MASK", 1, U8))
    14 => Some(FieldSpec::new("OUTPUT_SNMP", 2, U16))
    15 => Some(FieldSpec::new("IPV4_NEXT_HOP", 4, Ipv4))
    16 => Some(FieldSpec::new("SRC_AS", 2, U16))
    17 => Some(FieldSpec::new("DST_AS", 2, U16))
    18 => Some(FieldSpec::new("BGP_IPV4_NEXT_HOP", 4, Ipv4))
    19 => Some(FieldSpec::new("MUL_DST_PKTS", 4, U32))
    20 => Some(FieldSpec::new("MUL_DST_BYTES", 4, U32))
    21 => Some(FieldSpec::new("LAST_SWITCHED", 4, U32))
    22 => Some(FieldSpec::new("FIRST_SWITCHED", 4, U32))
    23 => Some(FieldSpec::new("OUT_BYTES", 4, U32))
    24 => Some(FieldSpec::new("OUT_PKTS", 4, U32))
    27 => Some(FieldSpec::new("IPV6_SRC_ADDR", 16, Ipv6))
    28 => Some(FieldSpec::new("IPV6_DST_ADDR", 16, Ipv6))
    29 => Some(FieldSpec::new("IPV6_SRC_MASK", 1, U8))
    30 => Some(FieldSpec::new("IPV6_DST_MASK", 1, U8))
    31 => Some(FieldSpec::new("IPV6_FLOW_LABEL", 3, Raw))
    32 => Some(FieldSpec::new("ICMP_TYPE", 2, U16))
    33 => Some(FieldSpec::new("MUL_IGMP_TYPE", 1, U8))
    34 => Some(FieldSpec::new("SAMPLING_INTERVAL", 4, U32))
    35 => Some(FieldSpec::new("SAMPLING_ALGORITHM", 1, U8))
    36 => Some(FieldSpec::new("FLOW_ACTIVE_TIMEOUT", 2, U16))
    37 => Some(FieldSpec::new("FLOW_INACTIVE_TIMEOUT", 2, U16))
    38 => Some(FieldSpec::new("ENGINE_TYPE", 1, U8))
    39 => Some(FieldSpec::new("ENGINE_ID", 1, U8))
    40 => Some(FieldSpec::new("TOTAL_BYTES_EXP", 4, U32))
    41 => Some(FieldSpec::new("TOTAL_PKTS_EXP", 4, U32))
    42 => Some(FieldSpec::new("TOTAL_FLOWS_EXP", 4, U32))
    46 => Some(FieldSpec::new("MPLS_TOP_LABEL_TYPE", 1, U8))
    47 => Some(FieldSpec::new("MPLS_TOP_LABEL_IP_ADDR", 4, Ipv4))
    48 => Some(FieldSpec::new("FLOW_SAMPLER_ID", 1, U8))
    52 => Some(FieldSpec::new("MIN_TTL", 1, U8))
    53 => Some(FieldSpec::new("MAX_TTL", 1, U8))
    55 => Some(FieldSpec::new("DST_TOS", 1, U8))
    56 => Some(FieldSpec::new("SRC_MAC", 6, Mac))
    57 => Some(FieldSpec::new("DST_MAC", 6, Mac))
    58 => Some(FieldSpec::new("SRC_VLAN", 2, U16))
    59 => Some(FieldSpec::new("DST_VLAN", 2, U16))
    60 => Some(FieldSpec::new("IP_PROTOCOL_VERSION", 1, U8))
    61 => Some(FieldSpec::new("DIRECTION", 1, U8))
    62 => Some(FieldSpec::new("IPV6_NEXT_HOP", 16, Ipv6))
    70 => Some(FieldSpec::new("MPLS_LABEL_1", 3, Raw))
    80 => Some(FieldSpec::new("IN_DST_MAC", 6, Mac))
    81 => Some(FieldSpec::new("OUT_SRC_MAC", 6, Mac))
    82 => Some(FieldSpec::new("IF_NAME", 0, VarString))
    83 => Some(FieldSpec::new("IF_DESC", 0, VarString))
    84 => Some(FieldSpec::new("SAMPLER_NAME", 0, VarString))
    85 => Some(FieldSpec::new("IN_PERMANENT_BYTES", 4, U32))
    86 => Some(FieldSpec::new("IN_PERMANENT_PKTS", 4, U32))
    88 => Some(FieldSpec::new("FRAGMENT_OFFSET", 2, U16))
    89 => Some(FieldSpec::new("FORWARDING_STATUS", 1, U8))
    95 => Some(FieldSpec::new("APPLICATION_DESCRIPTION", 0, VarString))
    96 => Some(FieldSpec::new("APPLICATION_NAME", 0, VarString))
    98 => Some(FieldSpec::new("APPLICATION_ID", 0, VarString))
    128 => Some(FieldSpec::new("BGP_NEXT_ADJACENT_AS", 2, U16))
    129 => Some(FieldSpec::new("BGP_PREV_ADJACENT_AS", 2, U16))
    148 => Some(FieldSpec::new("FLOW_ID", 8, U64))
    152 => Some(FieldSpec::new("FLOW_START_SECONDS", 4, U32))
    154 => Some(FieldSpec::new("FLOW_END_SECONDS", 4, U32))
    176 => Some(FieldSpec::new("ICMP_TYPE_IPV4", 1, U8))
    177 => Some(FieldSpec::new("ICMP_CODE_IPV4", 1, U8))
    225 => Some(FieldSpec::new("POST_NAT_SRC_IPV4_ADDR", 4, Ipv4))
    226 => Some(FieldSpec::new("POST_NAT_DST_IPV4_ADDR", 4, Ipv4))
    234 => Some(FieldSpec::new("INGRESS_VRFID", 4, U32))
    235 => Some(FieldSpec::new("EGRESS_VRFID", 4, U32))
    240 => Some(FieldSpec::new("POST_NAT_SRC_PORT", 2, U16))
    241 => Some(FieldSpec::new("POST_NAT_DST_PORT", 2, U16))
    25 => Some(FieldSpec::new("MIN_PKT_LNGTH", 2, U16))
    26 => Some(FieldSpec::new("MAX_PKT_LNGTH", 2, U16))
    49 => Some(FieldSpec::new("FLOW_SAMPLER_MODE", 1, U8))
    50 => Some(FieldSpec::new("FLOW_SAMPLER_RANDOM_INTERVAL", 4, U32))
    51 => Some(FieldSpec::new("FLOW_CLASS", 1, U8))
    54 => Some(FieldSpec::new("IPV4_IDENT", 2, U16))
    63 => Some(FieldSpec::new("IPV6_OPTION_HEADERS", 4, U32))
    71 => Some(FieldSpec::new("MPLS_LABEL_2", 3, Raw))
    72 => Some(FieldSpec::new("MPLS_LABEL_3", 3, Raw))
    73 => Some(FieldSpec::new("MPLS_LABEL_4", 3, Raw))
    74 => Some(FieldSpec::new("MPLS_LABEL_5", 3, Raw))
    75 => Some(FieldSpec::new("MPLS_LABEL_6", 3, Raw))
    76 => Some(FieldSpec::new("MPLS_LABEL_7", 3, Raw))
    77 => Some(FieldSpec::new("MPLS_LABEL_8", 3, Raw))
    78 => Some(FieldSpec::new("MPLS_LABEL_9", 3, Raw))
    79 => Some(FieldSpec::new("MPLS_LABEL_10", 3, Raw))
    130 => Some(FieldSpec::new("EXPORTER_IPV4_ADDR", 4, Ipv4))
    131 => Some(FieldSpec::new("EXPORTER_IPV6_ADDR", 16, Ipv6))
    132 => Some(FieldSpec::new("DROPPED_OCTET_DELTA", 8, U64))
    133 => Some(FieldSpec::new("DROPPED_PACKET_DELTA", 8, U64))
    134 => Some(FieldSpec::new("DROPPED_OCTET_TOTAL", 8, U64))
    135 => Some(FieldSpec::new("DROPPED_PACKET_TOTAL", 8, U64))
    150 => Some(FieldSpec::new("FLOW_START_MILLISECONDS", 8, U64))
    151 => Some(FieldSpec::new("FLOW_END_MILLISECONDS", 8, U64))
    153 => Some(FieldSpec::new("FLOW_END_SECONDS", 4, U32))
    155 => Some(FieldSpec::new("FLOW_END_DELTA_MICROSECONDS", 4, U32))
    156 => Some(FieldSpec::new("FLOW_START_SYS_UPTIME", 4, U32))
    157 => Some(FieldSpec::new("FLOW_END_SYS_UPTIME", 4, U32))
    160 => Some(FieldSpec::new("SYSTEM_INIT_TIME_MILLISECONDS", 8, U64))
    178 => Some(FieldSpec::new("ICMP_TYPE_IPV6", 1, U8))
    179 => Some(FieldSpec::new("ICMP_CODE_IPV6", 1, U8))
    180 => Some(FieldSpec::new("UDP_SRC_PORT", 2, U16))
    181 => Some(FieldSpec::new("UDP_DST_PORT", 2, U16))
    182 => Some(FieldSpec::new("TCP_SRC_PORT", 2, U16))
    183 => Some(FieldSpec::new("TCP_DST_PORT", 2, U16))
    227 => Some(FieldSpec::new("POST_NAT_SRC_IPV6_ADDR", 16, Ipv6))
    228 => Some(FieldSpec::new("POST_NAT_DST_IPV6_ADDR", 16, Ipv6))
    281 => Some(FieldSpec::new("POST_NAPT_SRC_IPV4_ADDR", 4, Ipv4))
    282 => Some(FieldSpec::new("POST_NAPT_DST_IPV4_ADDR", 4, Ipv4))
    _ => None
  }
}

///|
/// Cisco（企业编号 9）常用企业字段子集。完整 Cisco 企业字典
/// 未收录，未识别字段以原始字节保留。
pub fn cisco_field_spec(field_type : Int32) -> FieldSpec? {
  match field_type {
    94 => Some(FieldSpec::new("APPLICATION_DESCRIPTION_C9", 0, VarString))
    95 => Some(FieldSpec::new("APPLICATION_TAG_C9", 0, VarString))
    96 => Some(FieldSpec::new("APPLICATION_NAME_C9", 0, VarString))
    97 => Some(FieldSpec::new("POSTIPDIFFSERVCODEC_POINT_C9", 1, U8))
    98 => Some(FieldSpec::new("REPLICATION_FACTOR_C9", 4, U32))
    _ => None
  }
}

///|
/// 企业编号常用名称。未知编号返回十进制文本。
pub fn enterprise_name(enterprise : Int64) -> String {
  match enterprise {
    0L => "IANA"
    9L => "Cisco"
    29305L => "Citrix"
    _ => enterprise.to_string()
  }
}

///|
/// 字段语义描述（中文）。来源：RFC 3954 第 8 节与 IANA IPFIX
/// 信息元素注册表。未收录类型返回空串，供调用方自行兜底。
pub fn field_description(field_type : Int32) -> String {
  match field_type {
    1 => "入方向字节数（累计）"
    2 => "入方向包数（累计）"
    3 => "聚合流数"
    4 => "IP 协议号"
    5 => "源 ToS/DSCP"
    6 => "TCP 标志位累积值"
    7 => "L4 源端口"
    8 => "IPv4 源地址"
    9 => "源前缀掩码位数"
    10 => "入接口 SNMP ifIndex"
    11 => "L4 目的端口"
    12 => "IPv4 目的地址"
    13 => "目的前缀掩码位数"
    14 => "出接口 SNMP ifIndex"
    15 => "IPv4 下一跳"
    16 => "源自治域号"
    17 => "目的自治域号"
    18 => "BGP IPv4 下一跳"
    19 => "组播出方向包数"
    20 => "组播出方向字节数"
    21 => "流结束的系统运行时刻"
    22 => "流开始的系统运行时刻"
    23 => "出方向字节数（累计）"
    24 => "出方向包数（累计）"
    25 => "最小报文长度"
    26 => "最大报文长度"
    27 => "IPv6 源地址"
    28 => "IPv6 目的地址"
    29 => "IPv6 源前缀掩码位数"
    30 => "IPv6 目的前缀掩码位数"
    31 => "IPv6 流标签"
    32 => "ICMP 类型"
    33 => "组播 IGMP 类型"
    34 => "采样间隔"
    35 => "采样算法（0/1 确定性，2 随机）"
    36 => "活跃流超时（秒）"
    37 => "非活跃流超时（秒）"
    38 => "引擎类型"
    39 => "引擎编号"
    40 => "导出器字节总数"
    41 => "导出器包总数"
    42 => "导出器流总数"
    46 => "MPLS 顶层标签类型"
    47 => "MPLS 顶层标签转发地址"
    48 => "流采样器编号"
    49 => "采样器模式"
    50 => "采样器随机间隔"
    51 => "流类别"
    52 => "最小 TTL"
    53 => "最大 TTL"
    54 => "IPv4 标识字段"
    55 => "目的 ToS/DSCP"
    56 => "入方向源 MAC"
    57 => "出方向目的 MAC"
    58 => "源 VLAN 号"
    59 => "目的 VLAN 号"
    60 => "IP 版本（4/6）"
    61 => "流方向（0 入 1 出）"
    62 => "IPv6 下一跳"
    63 => "IPv6 逐跳选项头位图"
    70 => "MPLS 标签 1（20 位标签 + 3 位 EXP + S 位）"
    71 => "MPLS 标签 2"
    72 => "MPLS 标签 3"
    73 => "MPLS 标签 4"
    74 => "MPLS 标签 5"
    75 => "MPLS 标签 6"
    76 => "MPLS 标签 7"
    77 => "MPLS 标签 8"
    78 => "MPLS 标签 9"
    79 => "MPLS 标签 10"
    80 => "入方向目的 MAC"
    81 => "出方向源 MAC"
    82 => "接口名"
    83 => "接口描述"
    84 => "采样器名"
    85 => "入方向永久字节数"
    86 => "入方向永久包数"
    88 => "分片偏移"
    89 => "转发状态"
    95 => "应用描述（NBAR 等）"
    96 => "应用名"
    98 => "应用标识"
    128 => "BGP 下一邻接自治域"
    129 => "BGP 上一邻接自治域"
    130 => "导出器 IPv4 地址"
    131 => "导出器 IPv6 地址"
    132 => "被丢弃字节增量"
    133 => "被丢弃包增量"
    134 => "被丢弃字节总数"
    135 => "被丢弃包总数"
    148 => "流标识"
    150 => "流开始时刻（毫秒纪元）"
    151 => "流结束时刻（毫秒纪元）"
    152 => "流开始时刻（秒纪元）"
    153 => "流结束时刻（秒纪元）"
    155 => "流结束时间增量（微秒）"
    156 => "流开始时刻（系统运行）"
    157 => "流结束时刻（系统运行）"
    160 => "系统初始化时刻（毫秒纪元）"
    176 => "IPv4 ICMP 类型"
    177 => "IPv4 ICMP 代码"
    178 => "IPv6 ICMP 类型"
    179 => "IPv6 ICMP 代码"
    180 => "UDP 源端口"
    181 => "UDP 目的端口"
    182 => "TCP 源端口"
    183 => "TCP 目的端口"
    225 => "NAT 后 IPv4 源地址"
    226 => "NAT 后 IPv4 目的地址"
    227 => "NAT 后 IPv6 源地址"
    228 => "NAT 后 IPv6 目的地址"
    234 => "入方向 VRF 标识"
    235 => "出方向 VRF 标识"
    240 => "NAT 后源端口"
    241 => "NAT 后目的端口"
    281 => "NAPT 后 IPv4 源地址"
    282 => "NAPT 后 IPv4 目的地址"
    _ => ""
  }
}

///|
/// 字典收录的全部类型码（升序），供 CLI 枚举与测试遍历。
pub fn known_field_types() -> Array[Int32] {
  [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22,
    23, 24, 25, 26, 27, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42,
    46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 70, 71,
    72, 73, 74, 75, 76, 77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 88, 89, 95, 96, 98,
    128, 129, 130, 131, 132, 133, 134, 135, 148, 150, 151, 152, 153, 155, 156, 157,
    160, 176, 177, 178, 179, 180, 181, 182, 183, 225, 226, 227, 228, 234, 235, 240,
    241, 281, 282,
  ]
}

///|
/// 字段是否为差值计数器（每次导出清零重计）。
/// 计数器类字段做速率计算时需要用时间差归一。
pub fn field_is_counter(field_type : Int32) -> Bool {
  match field_type {
    1
    | 2
    | 19
    | 20
    | 23
    | 24
    | 40
    | 41
    | 42
    | 85
    | 86
    | 132
    | 133
    | 134
    | 135 => true
    _ => false
  }
}

///|
/// 模板字段声明转一行文本：企业前缀、类型名与宽度。
/// 未知类型以十进制码展示。
pub fn describe_template_field(f : TemplateField) -> String {
  let spec = field_spec_for(f)
  let name = match spec {
    Some(s) => s.name
    None => "\{f.field_type}"
  }
  let prefix = if f.enterprise == 0L {
    ""
  } else {
    "\{enterprise_name(f.enterprise)}/"
  }
  if f.length > 0 {
    "\{prefix}\{name}[\{f.length}]"
  } else {
    "\{prefix}\{name}[var]"
  }
}

///|
/// 按企业编号分派字段字典：0（IANA）走标准字典，9（Cisco）
/// 走企业字典，其余返回 None。
pub fn field_spec_for(f : TemplateField) -> FieldSpec? {
  if f.enterprise == 0L {
    field_spec(f.field_type)
  } else if f.enterprise == 9L {
    cisco_field_spec(f.field_type)
  } else {
    None
  }
}
