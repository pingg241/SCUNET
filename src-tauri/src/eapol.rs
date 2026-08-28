// EAPOL / EAP-MD5 协议层 —— 依据 8021x.exe 逆向结论(docs/06, 07)
// - 标准 Start + 锐捷私有 Start，响应交换机的 Identity/MD5 请求
// - MD5 摘要 = MD5(id ‖ 密码 ‖ Value-Size 指定的 challenge)(533200)
// - 锐捷封帧: Value-Size=16 + 摘要 + 身份串附加在声明长度之后(532AA0 case 4)
// - EAPOL-Start/Logoff 组播 01:80:C2:00:00:03

use crate::md5::md5;

pub const PAE_GROUP_MAC: [u8; 6] = [0x01, 0x80, 0xC2, 0x00, 0x00, 0x03];
pub const ETH_P_PAE: u16 = 0x888E;

pub const EAPOL_PACKET: u8 = 0;
pub const EAPOL_START: u8 = 1;
pub const EAPOL_LOGOFF: u8 = 2;
pub const EAPOL_PRIV_BF: u8 = 0xBF; // 191 USERINFO XML
pub const EAPOL_PRIV_C0: u8 = 0xC0; // 192 私有加密通道

pub const EAP_REQUEST: u8 = 1;
pub const EAP_RESPONSE: u8 = 2;
pub const EAP_SUCCESS: u8 = 3;
pub const EAP_FAILURE: u8 = 4;

pub const EAP_IDENTITY: u8 = 1;
pub const EAP_MD5: u8 = 4;
pub const EAP_PEAP: u8 = 25;

/// 以太帧 + EAPOL 头 + EAP 载荷
pub fn eapol_frame_to(dst_mac: &[u8; 6], src_mac: &[u8; 6], etype: u8, body: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(18 + body.len());
    f.extend_from_slice(dst_mac);
    f.extend_from_slice(src_mac);
    f.extend_from_slice(&ETH_P_PAE.to_be_bytes());
    f.push(1); // EAPOL version (532AA0: v11+20 = 1)
    f.push(etype);
    f.extend_from_slice(&(body.len() as u16).to_be_bytes());
    f.extend_from_slice(body);
    f
}

pub fn eap_response(ident: u8, etype: u8, value: &[u8], trailing: &[u8]) -> Vec<u8> {
    // EAP len = 5 + value + trailing —— 锐捷身份后缀计入长度字段但按 Value-Size 截断读取
    let len = (5 + value.len() + trailing.len()) as u16;
    let mut b = Vec::with_capacity(5 + value.len() + trailing.len());
    b.push(EAP_RESPONSE);
    b.push(ident);
    b.extend_from_slice(&len.to_be_bytes());
    b.push(etype);
    b.extend_from_slice(value);
    b.extend_from_slice(trailing);
    b
}

pub fn build_start(src_mac: &[u8; 6]) -> Vec<u8> {
    eapol_frame_to(&PAE_GROUP_MAC, src_mac, EAPOL_START, &[])
}

pub fn build_ruijie_start(
    src_mac: &[u8; 6],
    identity: &[u8],
    password: &[u8],
    service: &str,
    client_check: &[u8; 32],
) -> Vec<u8> {
    let mut frame = eapol_frame_to(&crate::ruijie::GROUP_MAC, src_mac, EAPOL_START, &[]);
    frame.extend_from_slice(&crate::ruijie::trailer(
        crate::ruijie::Stage::Start,
        src_mac,
        identity,
        password,
        &[],
        service,
        client_check,
    ));
    frame
}

pub fn build_logoff(src_mac: &[u8; 6]) -> Vec<u8> {
    eapol_frame_to(&PAE_GROUP_MAC, src_mac, EAPOL_LOGOFF, &[])
}

pub fn build_ruijie_logoff(
    dst_mac: &[u8; 6],
    src_mac: &[u8; 6],
    identity: &[u8],
    password: &[u8],
    challenge: &[u8],
    service: &str,
    client_check: &[u8; 32],
) -> Vec<u8> {
    let mut frame = eapol_frame_to(dst_mac, src_mac, EAPOL_LOGOFF, &[]);
    frame.extend_from_slice(&crate::ruijie::trailer(
        crate::ruijie::Stage::Logoff,
        src_mac,
        identity,
        password,
        challenge,
        service,
        client_check,
    ));
    frame
}

pub fn build_identity(src_mac: &[u8; 6], ident: u8, identity: &[u8]) -> Vec<u8> {
    build_identity_to(&PAE_GROUP_MAC, src_mac, ident, identity)
}

pub fn build_identity_to(
    dst_mac: &[u8; 6],
    src_mac: &[u8; 6],
    ident: u8,
    identity: &[u8],
) -> Vec<u8> {
    eapol_frame_to(
        dst_mac,
        src_mac,
        EAPOL_PACKET,
        &eap_response(ident, EAP_IDENTITY, identity, &[]),
    )
}

pub fn build_ruijie_identity(
    dst_mac: &[u8; 6],
    src_mac: &[u8; 6],
    ident: u8,
    identity: &[u8],
    password: &[u8],
    service: &str,
    client_check: &[u8; 32],
) -> Vec<u8> {
    let mut frame = build_identity_to(dst_mac, src_mac, ident, identity);
    frame.extend_from_slice(&crate::ruijie::trailer(
        crate::ruijie::Stage::Identity,
        src_mac,
        identity,
        password,
        &[],
        service,
        client_check,
    ));
    frame
}

/// 锐捷私有 MD5 响应: Value-Size=16 + 摘要 + 身份后缀
/// 摘要输入 = id ‖ 密码 ‖ 完整挑战区(challenge + 私有TLV, 533200)
pub fn build_md5_response(
    dst_mac: &[u8; 6],
    src_mac: &[u8; 6],
    ident: u8,
    password: &[u8],
    challenge_area: &[u8],
    identity: &[u8],
    service: &str,
    client_check: &[u8; 32],
) -> Vec<u8> {
    let mut h = Vec::with_capacity(1 + password.len() + challenge_area.len());
    h.push(ident);
    h.extend_from_slice(password);
    h.extend_from_slice(challenge_area);
    let digest = md5(&h);
    let mut value = Vec::with_capacity(17);
    value.push(16); // Value-Size
    value.extend_from_slice(&digest);
    let mut frame = eapol_frame_to(
        dst_mac,
        src_mac,
        EAPOL_PACKET,
        &eap_response(ident, EAP_MD5, &value, identity),
    );
    frame.extend_from_slice(&crate::ruijie::trailer(
        crate::ruijie::Stage::Md5,
        src_mac,
        identity,
        password,
        challenge_area,
        service,
        client_check,
    ));
    frame
}

/// 收到的以太帧(>=18B)快速判定: 是否 EAPOL
pub fn is_eapol(raw: &[u8]) -> bool {
    raw.len() >= 18 && raw[12] == 0x88 && raw[13] == 0x8E
}

pub fn eapol_type(raw: &[u8]) -> u8 {
    raw[15]
}

/// EAP 部分起止(帧偏移 18 起)
pub fn eap_body(raw: &[u8]) -> &[u8] {
    &raw[18..]
}

/// 解析出的 EAP 头信息
#[derive(Debug, Clone)]
#[allow(dead_code)] // len 保留供 UI 调试展示
pub struct EapInfo {
    pub code: u8,
    pub ident: u8,
    pub len: u16,
    pub etype: u8,      // 0 = 无(长度不足)
    pub edata: Vec<u8>, // type 之后的数据
}

pub fn parse_eap(raw: &[u8]) -> Option<EapInfo> {
    let b = eap_body(raw);
    if b.len() < 4 {
        return None;
    }
    let len = u16::from_be_bytes([b[2], b[3]]) as usize;
    if len < 4 || b.len() < len {
        return None;
    }
    let has_type = b[0] == EAP_REQUEST || b[0] == EAP_RESPONSE;
    if has_type && len < 5 {
        return None;
    }
    let etype = if has_type { b[4] } else { 0 };
    let data_start = if has_type { 5 } else { 4 };
    let edata = b[data_start..len].to_vec();
    Some(EapInfo {
        code: b[0],
        ident: b[1],
        len: len as u16,
        etype,
        edata,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mac() -> [u8; 6] {
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66]
    }

    #[test]
    fn md5_response_framing() {
        // 与 eapol_client.py 验证过的字节布局一致
        let dst = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let f = build_md5_response(
            &dst,
            &mac(),
            5,
            b"pw",
            b"AAAAAAAAAAAAAAAA",
            "20230001@telecom".as_bytes(),
            "电信出口",
            &[b'a'; 32],
        );
        assert_eq!(&f[..6], &dst);
        assert_eq!(&f[12..14], &[0x88, 0x8E]);
        assert_eq!(f[15], EAPOL_PACKET);
        let eap = &f[18..];
        assert_eq!(eap[0], EAP_RESPONSE);
        assert_eq!(eap[1], 5);
        let len = u16::from_be_bytes([eap[2], eap[3]]);
        assert_eq!(len as usize, 22 + "20230001@telecom".len());
        assert_eq!(eap[4], EAP_MD5);
        assert_eq!(eap[5], 16); // Value-Size
        assert_eq!(eap[6..22].len(), 16); // digest
        assert_eq!(&eap[22..22 + "20230001@telecom".len()], b"20230001@telecom"); // 身份后缀
        assert_eq!(f.len(), 18 + len as usize + 570);
    }

    #[test]
    fn identity_frame() {
        let f = build_identity(&mac(), 1, b"user");
        assert_eq!(f[15], EAPOL_PACKET);
        let eap = &f[18..];
        assert_eq!(eap[0], EAP_RESPONSE);
        assert_eq!(eap[4], EAP_IDENTITY);
        assert_eq!(&eap[5..], b"user");
    }

    #[test]
    fn ruijie_logoff_frame() {
        let dst = [0, 0x1a, 0xa9, 0x17, 0xff, 0xff];
        let frame = build_ruijie_logoff(
            &dst,
            &mac(),
            b"user",
            b"password",
            &[0x5a; 16],
            "电信出口",
            &[b'A'; 32],
        );
        assert_eq!(&frame[..6], &dst);
        assert_eq!(frame[15], EAPOL_LOGOFF);
        assert_eq!(&frame[16..18], &[0, 0]);
        assert_eq!(frame.len(), 588);
    }

    #[test]
    fn parses_four_byte_success() {
        let raw = eapol_frame_to(
            &mac(),
            &[1, 2, 3, 4, 5, 6],
            EAPOL_PACKET,
            &[EAP_SUCCESS, 7, 0, 4],
        );
        let eap = parse_eap(&raw).unwrap();
        assert_eq!(eap.code, EAP_SUCCESS);
        assert_eq!(eap.ident, 7);
        assert_eq!(eap.etype, 0);
        assert!(eap.edata.is_empty());
    }
}
