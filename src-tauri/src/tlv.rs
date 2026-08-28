// 0x1311 私有 TLV 解析 —— 依据 docs/07(534F30 / 536710)
// [u32 magic=0x1311 网络序][u8 type][u8 len(含 type+len 2B)][data(len-2)]
// 0xBF USERINFO XML 帧 + 0xC0 私有通道(日志级处理)

use crate::md5::md5_multi;

pub const MAGIC_1311: [u8; 4] = [0x00, 0x00, 0x13, 0x11];
pub const RC4_KEY: &[u8] = b"com.ruijie.www"; // 14 字节, 无 NUL(534F30 核实)

#[derive(Debug, Clone)]
pub struct Tlv {
    pub t: u8,
    pub data: Vec<u8>,
}

/// 定位 0x1311 magic, 返回首个位置
pub fn find_1311(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|w| w == MAGIC_1311)
}

/// 解析 TLV 游程(从 magic 处开始)
/// 帧格式: [4B magic][1B type][1B len(含 type+len 2B)][len-2 字节数据] → 单个 TLV 总长 = 4 + len
pub fn parse_tlv_stream(data: &[u8]) -> Vec<Tlv> {
    let mut out = Vec::new();
    let mut p = 0;
    while p + 6 <= data.len() {
        if data[p..p + 4] != MAGIC_1311 {
            break;
        }
        let t = data[p + 4];
        let ln = data[p + 5] as usize;
        if ln < 2 || p + 4 + ln > data.len() {
            break;
        }
        out.push(Tlv {
            t,
            data: data[p + 6..p + 4 + ln].to_vec(),
        });
        p += 4 + ln;
    }
    out
}

pub fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut s: Vec<u8> = (0..=255u8).collect();
    let mut j = 0usize;
    for i in 0..256 {
        j = (j + s[i] as usize + key[i % key.len()] as usize) & 0xFF;
        s.swap(i, j);
    }
    let mut out = Vec::with_capacity(data.len());
    let (mut i, mut j) = (0usize, 0usize);
    for &b in data {
        i = (i + 1) & 0xFF;
        j = (j + s[i] as usize) & 0xFF;
        s.swap(i, j);
        out.push(b ^ s[(s[i] as usize + s[j] as usize) & 0xFF]);
    }
    out
}

#[allow(dead_code)] // 供 UI 展示/调试用
pub const TLV_NAMES: &[(u8, &str)] = &[
    (55, "字符串"),
    (60, "提示"),
    (61, "提示"),
    (86, "IP(服务器?)"),
    (89, "数值"),
    (90, "数值"),
    (91, "数值"),
    (92, "RC4凭据A"),
    (93, "RC4凭据B"),
    (94, "凭据C"),
    (97, "阶段状态"),
    (101, "报告串"),
    (102, "用户信息"),
    (104, "字符串"),
    (110, "数值"),
    (114, "字符串"),
    (115, "数值"),
    (116, "数值"),
    (117, "u16"),
    (119, "bool"),
    (121, "bool"),
    (128, "数值"),
    (152, "数值"),
];

#[allow(dead_code)]
pub fn tlv_name(t: u8) -> String {
    TLV_NAMES
        .iter()
        .find(|(k, _)| *k == t)
        .map(|(_, v)| v.to_string())
        .unwrap_or_else(|| format!("未知({})", t))
}

/// 面向 UI 的解析结果
#[derive(Debug, Clone)]
pub struct EnvelopeReport {
    pub messages: Vec<String>,    // 提示文本(60/61/101/104/114/55)
    pub user_info: Vec<String>,   // 102 多行用户信息
    pub credentials: Vec<String>, // 92/93 RC4 解密 hex(展示用)
    pub raw_tlvs: usize,
}

impl EnvelopeReport {
    #[allow(dead_code)]
    pub fn is_empty(&self) -> bool {
        self.messages.is_empty() && self.user_info.is_empty() && self.raw_tlvs == 0
    }
}

fn decode_text_gbk(data: &[u8]) -> String {
    crate::gbk::decode(data)
}

/// 解析一整段可能含 0x1311 的数据(challenge 后私有块 / Success-Failure 信封)
pub fn parse_envelope(data: &[u8]) -> EnvelopeReport {
    let mut rep = EnvelopeReport {
        messages: Vec::new(),
        user_info: Vec::new(),
        credentials: Vec::new(),
        raw_tlvs: 0,
    };
    let idx = match find_1311(data) {
        Some(i) => i,
        None => return rep,
    };
    for tlv in parse_tlv_stream(&data[idx..]) {
        rep.raw_tlvs += 1;
        match tlv.t {
            60 | 61 | 101 | 104 | 114 | 55 => {
                let s = decode_text_gbk(&tlv.data);
                if !s.is_empty() {
                    rep.messages.push(s);
                }
            }
            102 => {
                let s = decode_text_gbk(&tlv.data);
                for line in s
                    .split(|c| c == '\n' || c == '\r')
                    .filter(|l| !l.is_empty())
                {
                    rep.user_info.push(line.to_string());
                }
            }
            92 | 93 => {
                let dec = rc4(RC4_KEY, &tlv.data);
                rep.credentials
                    .push(dec.iter().map(|b| format!("{:02x}", b)).collect());
            }
            _ => {}
        }
    }
    rep
}

/// 0xBF USERINFO 帧校验: MD5(帧体[:-16] ‖ challenge种子) == 帧尾16B(470F20)
pub fn verify_bf_frame(raw: &[u8], challenge_seed: &[u8]) -> Option<String> {
    if raw.len() < 296 {
        return None;
    }
    let body = &raw[18..];
    if body.len() < 7 || &body[4..7] != &[0x1C, 0x03, 0x08] {
        return None;
    }
    let tail = &raw[raw.len() - 16..];
    let digest = md5_multi(&[&raw[..raw.len() - 16], challenge_seed]);
    if digest != tail {
        return None; // 校验失败
    }
    // XML: body 偏移 9 起, 253B, NUL 结尾
    let xml_zone = &body[9..(9 + 253).min(body.len())];
    let end = xml_zone
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(xml_zone.len());
    Some(crate::gbk::decode(&xml_zone[..end]))
}

/// 0xC0 三段校验: MD5(帧体[:-16] ‖ 身份@前段 ‖ "all pretty girls love linym")(472A80)
pub fn verify_c0_frame(raw: &[u8], identity: &str) -> bool {
    if raw.len() < 50 {
        return false;
    }
    let km = identity.as_bytes();
    let at = km.iter().position(|&b| b == b'@');
    let key_material: &[u8] = match at {
        Some(0) | None => km,
        Some(p) => &km[..p],
    };
    let digest = md5_multi(&[
        &raw[..raw.len() - 16],
        key_material,
        b"all pretty girls love linym",
    ]);
    digest == &raw[raw.len() - 16..]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::md5::md5;

    #[test]
    fn tlv_roundtrip() {
        let mut data = Vec::new();
        data.extend_from_slice(&MAGIC_1311);
        data.push(61);
        data.push(2 + 3);
        data.extend_from_slice(b"abc");
        data.extend_from_slice(&MAGIC_1311);
        data.push(102);
        data.push(2 + 2);
        data.extend_from_slice(b"hi");
        let tlvs = parse_tlv_stream(&data);
        assert_eq!(tlvs.len(), 2);
        assert_eq!(tlvs[0].t, 61);
        assert_eq!(tlvs[0].data, b"abc");
        assert_eq!(tlvs[1].t, 102);
        assert_eq!(tlvs[1].data, b"hi");
    }

    #[test]
    fn rc4_known_vector() {
        // RC4 key="Key", data="Plaintext" → BBF316E8D940AF0AD3
        let out = rc4(b"Key", b"Plaintext");
        let hexs: String = out.iter().map(|b| format!("{:02X}", b)).collect();
        assert_eq!(hexs, "BBF316E8D940AF0AD3");
    }

    #[test]
    fn bf_frame_verify() {
        // 构造合法 0xBF 帧
        let mut body = vec![0u8; 278];
        body[4] = 0x1C;
        body[5] = 0x03;
        body[6] = 0x08;
        let xml = b"<USERINFO>hi</USERINFO>";
        body[9..9 + xml.len()].copy_from_slice(xml);
        let seed = [7u8; 16];
        let mut raw = vec![0u8; 18];
        raw[15] = 0xBF;
        let digest = md5_multi(&[&raw[..18], &seed]);
        raw.extend_from_slice(&body);
        // 尾 16B = MD5(全帧[:-16] ‖ seed)
        let mut full = raw.clone();
        full[18] = 1; // 改一点数据使内容非零
        let d2 = md5_multi(&[&full[..full.len()], &seed]); // 帧体[:len] 但我们还没加尾巴
        full.extend_from_slice(&d2);
        let d3 = md5_multi(&[&full[..full.len() - 16], &seed]);
        assert_eq!(d2, d3);
        let xml_out = verify_bf_frame(&full, &seed);
        assert!(xml_out.is_some());
        assert!(xml_out.unwrap().contains("USERINFO"));
        // 错种子失败
        assert!(verify_bf_frame(&full, &[8u8; 16]).is_none());
    }

    #[test]
    fn c0_verify() {
        let mut body = vec![2u8, 0x01, 0x08];
        body.extend_from_slice(&vec![0x41u8; 60]);
        let mut raw = vec![0u8; 18];
        raw[15] = 0xC0;
        raw.extend_from_slice(&body);
        let d = md5_multi(&[&raw[..], b"user", b"all pretty girls love linym"]);
        raw.extend_from_slice(&d);
        assert!(verify_c0_frame(&raw, "user@telecom"));
        assert!(!verify_c0_frame(&raw, "other"));
    }

    #[test]
    fn md5_idf() {
        // python: hashlib.md5(b'md5') = 1bc29b36f623ba82aaf6724fd3b16718
        let d = md5(b"md5");
        let hexs: String = d.iter().map(|b| format!("{:02x}", b)).collect();
        assert_eq!(hexs, "1bc29b36f623ba82aaf6724fd3b16718");
    }
}
