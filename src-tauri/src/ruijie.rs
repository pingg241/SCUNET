use crate::md5::md5;

pub const GROUP_MAC: [u8; 6] = [0x01, 0xd0, 0xf8, 0x00, 0x00, 0x03];

const HEADER_DNS: [u8; 4] = [202, 115, 39, 9];
const CAMPUS_DNS: [u8; 4] = [202, 115, 39, 6];

#[derive(Clone, Copy)]
pub enum Stage {
    Start,
    Identity,
    Md5,
    Logoff,
}

fn reverse_not(mut byte: u8) -> u8 {
    let mut result = 0u8;
    for _ in 0..8 {
        result = (result << 1) | (byte & 1);
        byte >>= 1;
    }
    !result
}

fn encoded_network_header(mac: &[u8; 6], include_ip: bool) -> [u8; 23] {
    encode_network_header(crate::nic::network_info(mac), include_ip)
}

fn encode_network_header(info: Option<crate::nic::NetworkInfo>, include_ip: bool) -> [u8; 23] {
    let mut header = [0u8; 23];
    header[2] = 0x13;
    header[3] = 0x11;
    if let Some(info) = info {
        header[4] = u8::from(info.dhcp);
        if include_ip || !info.dhcp {
            header[5..9].copy_from_slice(&info.ip);
        }
        header[9..13].copy_from_slice(&info.mask);
        header[13..17].copy_from_slice(&info.gateway);
    }
    header[17..21].copy_from_slice(&HEADER_DNS);

    let mut crc = 0u16;
    for byte in &header[..21] {
        crc ^= (*byte as u16) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    header[21..23].copy_from_slice(&crc.to_be_bytes());
    header.map(reverse_not)
}

fn property(out: &mut Vec<u8>, kind: u8, value: &[u8]) {
    out.push(0x1a);
    out.push((value.len() + 8) as u8);
    out.extend_from_slice(&[0, 0, 0x13, 0x11, kind, (value.len() + 2) as u8]);
    out.extend_from_slice(value);
}

fn padded<const N: usize>(value: &[u8]) -> [u8; N] {
    let mut result = [0u8; N];
    let len = N.min(value.len());
    result[..len].copy_from_slice(&value[..len]);
    result
}

fn hex<const N: usize>(bytes: &[u8], uppercase: bool) -> [u8; N] {
    let mut result = [0u8; N];
    let digits = if uppercase {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    for (i, byte) in bytes.iter().take(N / 2).enumerate() {
        result[i * 2] = digits[(byte >> 4) as usize];
        result[i * 2 + 1] = digits[(byte & 0xf) as usize];
    }
    result
}

#[cfg(windows)]
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptGenRandom(
        algorithm: *mut std::ffi::c_void,
        buffer: *mut u8,
        len: u32,
        flags: u32,
    ) -> i32;
}

pub fn random_client_check(uppercase: bool) -> [u8; 32] {
    let mut random = [0u8; 16];
    #[cfg(windows)]
    unsafe {
        BCryptGenRandom(std::ptr::null_mut(), random.as_mut_ptr(), 16, 2);
    }
    #[cfg(target_os = "linux")]
    {
        use std::io::Read;
        if std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .is_err()
        {
            let seed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
                .to_ne_bytes();
            random.copy_from_slice(&crate::md5::md5(&seed));
        }
    }
    hex(&random, uppercase)
}

fn encrypt_private_password(identity: &[u8], password: &[u8], seed: &[u8; 16]) -> [u8; 16] {
    let mut input = Vec::with_capacity(identity.len() + 16);
    input.extend_from_slice(identity);
    input.extend_from_slice(seed);
    let mask = md5(&input);
    let mut encrypted = mask;
    for (dst, src) in encrypted.iter_mut().zip(password.iter().take(16)) {
        *dst ^= src;
    }
    encrypted
}

pub fn trailer(
    stage: Stage,
    mac: &[u8; 6],
    identity: &[u8],
    password: &[u8],
    challenge: &[u8],
    service: &str,
    client_check: &[u8; 32],
) -> Vec<u8> {
    let mut seed = [0u8; 16];
    let seed_len = seed.len().min(challenge.len());
    seed[..seed_len].copy_from_slice(&challenge[..seed_len]);

    let mut out = Vec::with_capacity(570);
    out.extend_from_slice(&encoded_network_header(mac, matches!(stage, Stage::Logoff)));
    out.extend_from_slice(&[0, 0, 0x13, 0x11]);
    out.extend_from_slice(&padded::<32>(b"8021x.exe"));
    out.extend_from_slice(&[6, 0x52, 0, 0]);
    out.push(match stage {
        Stage::Identity => 0x2d,
        Stage::Start | Stage::Md5 | Stage::Logoff => 1,
    });
    out.extend_from_slice(&[0, 0, 0x13, 0x11]);
    let block_len = out.len();
    out.extend_from_slice(&[0, 0]);

    property(&mut out, 0x17, client_check);
    property(
        &mut out,
        0x18,
        &[0, 0, 0, u8::from(!matches!(stage, Stage::Logoff))],
    );
    property(&mut out, 0x2d, mac);
    property(
        &mut out,
        0x2f,
        &encrypt_private_password(identity, password, &seed),
    );
    property(&mut out, 0x35, &[2]);
    let network = crate::nic::network_info(mac);
    property(
        &mut out,
        0x36,
        &network.map(|n| n.ipv6_gateway).unwrap_or_default(),
    );
    property(
        &mut out,
        0x38,
        &network.map(|n| n.ipv6_local).unwrap_or_default(),
    );
    property(
        &mut out,
        0x4e,
        &network.map(|n| n.ipv6_global).unwrap_or_default(),
    );
    property(&mut out, 0x4d, &[0; 128]);
    property(&mut out, 0x39, &padded::<32>(&crate::gbk::encode(service)));
    property(&mut out, 0x54, &padded::<64>(b"Static:AB45A862"));
    property(&mut out, 0x62, &[0]);
    property(&mut out, 0x6b, &[0]);
    property(&mut out, 0x7e, &[0, 0, 1, 0, 0, 0x0c, 0, 0]);
    property(&mut out, 0x70, &[0x40]);
    property(&mut out, 0x6f, &[0]);
    property(&mut out, 0x79, &[2]);
    property(
        &mut out,
        0x76,
        CAMPUS_DNS
            .iter()
            .map(u8::to_string)
            .collect::<Vec<_>>()
            .join(".")
            .as_bytes(),
    );

    let len = (out.len() - block_len - 2) as u16;
    out[block_len..block_len + 2].copy_from_slice(&len.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_trailer_has_expected_layout() {
        let trailer = trailer(
            Stage::Md5,
            &[0xd0, 0xad, 0x08, 0xa0, 0x39, 0x7c],
            b"student",
            b"password",
            &[0x5a; 16],
            "电信出口",
            &[b'a'; 32],
        );
        assert_eq!(trailer.len(), 570);
        assert_eq!(&trailer[23..27], &[0, 0, 0x13, 0x11]);

        let header = encode_network_header(
            Some(crate::nic::NetworkInfo {
                dhcp: true,
                ip: [223, 129, 16, 87],
                mask: [255, 255, 252, 0],
                gateway: [223, 129, 19, 254],
                ipv6_gateway: [0; 16],
                ipv6_local: [0; 16],
                ipv6_global: [0; 16],
            }),
            false,
        );
        assert_eq!(
            header,
            [
                0xff, 0xff, 0x37, 0x77, 0x7f, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0xc0, 0xff, 0x04,
                0x7e, 0x37, 0x80, 0xac, 0x31, 0x1b, 0x6f, 0xde, 0x69,
            ]
        );

        let logoff_header = encode_network_header(
            Some(crate::nic::NetworkInfo {
                dhcp: true,
                ip: [223, 129, 16, 87],
                mask: [255, 255, 252, 0],
                gateway: [223, 129, 19, 254],
                ipv6_gateway: [0; 16],
                ipv6_local: [0; 16],
                ipv6_global: [0; 16],
            }),
            true,
        );
        assert_eq!(
            logoff_header,
            [
                0xff, 0xff, 0x37, 0x77, 0x7f, 0x04, 0x7e, 0xf7, 0x15, 0x00, 0x00, 0xc0, 0xff, 0x04,
                0x7e, 0x37, 0x80, 0xac, 0x31, 0x1b, 0x6f, 0xf8, 0x55,
            ]
        );
    }
}
