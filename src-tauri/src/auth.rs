// 认证状态机 + 收发循环 —— 移植 eapol_client.py 验证过的逻辑(docs/06)
// 后台线程跑, 通过 channel 向 UI 推事件

use std::sync::{mpsc::Sender, Arc, Mutex};
use std::time::{Duration, Instant};

use crate::eapol::*;
use crate::md5::md5_multi;
use crate::tlv;
use crate::wpcap::Cap;

#[derive(Debug, Clone, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AuthEvent {
    Started { nic: String },
    Log { msg: String },
    ServerMessage { text: String },     // 0x1311 TLV 60/61/101...
    UserInfo { lines: Vec<String> },    // TLV 102 多行
    Credentials { hexes: Vec<String> }, // TLV 92/93
    Success { dhcp_refreshed: bool },
    Failure { reason: String },
    LoggedOff { confirmed: bool },
    LogoffFailure { reason: String },
    Timeout { detail: String },
    PeapUnsupported,
}

pub struct AuthConfig {
    pub identity: String,
    pub password: String,
    pub service: String,
    pub mac: [u8; 6],
    pub timeout_secs: u64,
    pub session_store: Arc<Mutex<Option<AuthSession>>>,
}

#[derive(Clone)]
pub struct AuthSession {
    pub authenticator: [u8; 6],
    pub identity: String,
    pub password: String,
    pub service: String,
    pub challenge: [u8; 16],
}

fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let parts: Vec<&str> = s.split(':').collect();
    if parts.len() != 6 {
        return None;
    }
    let mut m = [0u8; 6];
    for (i, p) in parts.iter().enumerate() {
        m[i] = u8::from_str_radix(p, 16).ok()?;
    }
    Some(m)
}

pub fn run(device: &str, cfg: AuthConfig, tx: Sender<AuthEvent>) {
    let send = |e: AuthEvent| {
        let _ = tx.send(e);
    };
    send(AuthEvent::Started {
        nic: device.to_string(),
    });

    let cap = match Cap::open(device) {
        Ok(c) => c,
        Err(e) => {
            send(AuthEvent::Failure {
                reason: format!("打开网卡失败: {}", e),
            });
            return;
        }
    };

    let my_mac = cfg.mac;
    let my_mac_bytes = my_mac;
    let mut last_challenge_seed: Vec<u8> = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(cfg.timeout_secs);
    let mut last_start = Instant::now() - Duration::from_secs(10);
    let mut request_received = false;
    let session_check = crate::ruijie::random_client_check(true);
    let mut last_authenticator = [0u8; 6];

    loop {
        if Instant::now() > deadline {
            send(AuthEvent::Timeout {
                detail: "未收到 EAP-Success".into(),
            });
            return;
        }

        // 每 3s 同时发送标准与锐捷私有 Start，收到服务器请求后停止重发。
        if !request_received && last_start.elapsed() >= Duration::from_secs(3) {
            if let Err(e) = cap.send(&build_start(&my_mac_bytes)) {
                send(AuthEvent::Log {
                    msg: format!("EAPOL-Start 发送失败: {}", e),
                });
            }
            if let Err(e) = cap.send(&build_ruijie_start(
                &my_mac_bytes,
                cfg.identity.as_bytes(),
                cfg.password.as_bytes(),
                &cfg.service,
                &session_check,
            )) {
                send(AuthEvent::Log {
                    msg: format!("锐捷 EAPOL-Start 发送失败: {}", e),
                });
            }
            last_start = Instant::now();
        }

        // 收包(200ms 超时一次)
        match cap.next() {
            Ok(Some(raw)) => {
                if !is_eapol(&raw) || raw.len() < 18 {
                    continue;
                }
                // 目标校验: 本机或 PAE 组播
                let dst = &raw[0..6];
                if dst != my_mac_bytes && dst != PAE_GROUP_MAC {
                    continue;
                }
                match eapol_type(&raw) {
                    EAPOL_PRIV_BF => {
                        if let Some(xml) = tlv::verify_bf_frame(&raw, &last_challenge_seed) {
                            send(AuthEvent::ServerMessage {
                                text: format!("[USERINFO] {}", xml),
                            });
                        } else if last_challenge_seed.is_empty() {
                            send(AuthEvent::Log {
                                msg: "0xBF 帧校验失败(尚未收到 challenge, 忽略)".into(),
                            });
                        } else {
                            send(AuthEvent::Log {
                                msg: "0xBF 帧校验失败(忽略)".into(),
                            });
                        }
                    }
                    EAPOL_PRIV_C0 => {
                        let ok = tlv::verify_c0_frame(&raw, &cfg.identity);
                        send(AuthEvent::Log {
                            msg: format!("0xC0 私有通道帧({}校验)", if ok { "√" } else { "!" }),
                        });
                    }
                    EAPOL_PACKET => {
                        let eap = match parse_eap(&raw) {
                            Some(e) => e,
                            None => continue,
                        };
                        match eap.code {
                            EAP_REQUEST => {
                                request_received = true;
                                let authenticator: [u8; 6] = raw[6..12].try_into().unwrap();
                                last_authenticator = authenticator;
                                match eap.etype {
                                    EAP_IDENTITY => {
                                        send(AuthEvent::Log {
                                            msg: "服务器请求 Identity".into(),
                                        });
                                        if let Err(e) = cap.send(&build_ruijie_identity(
                                            &authenticator,
                                            &my_mac_bytes,
                                            eap.ident,
                                            cfg.identity.as_bytes(),
                                            cfg.password.as_bytes(),
                                            &cfg.service,
                                            &session_check,
                                        )) {
                                            send(AuthEvent::Log {
                                                msg: format!("Identity 响应发送失败: {}", e),
                                            });
                                        }
                                    }
                                    EAP_MD5 => {
                                        if eap.edata.is_empty() {
                                            continue;
                                        }
                                        let clen = eap.edata[0] as usize;
                                        let challenge_end = (1 + clen).min(eap.edata.len());
                                        let challenge_area = eap.edata[1..challenge_end].to_vec();
                                        let challenge =
                                            &eap.edata[1..(1 + clen).min(eap.edata.len())];
                                        last_challenge_seed =
                                            challenge[..16.min(challenge.len())].to_vec();
                                        send(AuthEvent::Log {
                                            msg: format!("MD5-Challenge({}B)", clen),
                                        });
                                        // challenge 后私有 TLV
                                        if eap.edata.len() > challenge_end {
                                            let rest = &eap.edata[challenge_end..];
                                            if tlv::find_1311(rest).is_some() {
                                                let rep = tlv::parse_envelope(rest);
                                                if !rep.messages.is_empty() {
                                                    for m in rep.messages {
                                                        send(AuthEvent::ServerMessage { text: m });
                                                    }
                                                }
                                                if !rep.user_info.is_empty() {
                                                    send(AuthEvent::UserInfo {
                                                        lines: rep.user_info,
                                                    });
                                                }
                                            }
                                        }
                                        // 发送 MD5 响应(锐捷封帧: 摘要 + 身份后缀)
                                        let md5_check = crate::ruijie::random_client_check(false);
                                        let result = cap.send(&build_md5_response(
                                            &authenticator,
                                            &my_mac_bytes,
                                            eap.ident,
                                            cfg.password.as_bytes(),
                                            &challenge_area,
                                            cfg.identity.as_bytes(),
                                            &cfg.service,
                                            &md5_check,
                                        ));
                                        match result {
                                            Ok(()) => send(AuthEvent::Log {
                                                msg: "已发送 MD5 响应".into(),
                                            }),
                                            Err(e) => send(AuthEvent::Log {
                                                msg: format!("MD5 响应发送失败: {}", e),
                                            }),
                                        }
                                    }
                                    EAP_PEAP => {
                                        send(AuthEvent::PeapUnsupported);
                                        return;
                                    }
                                    t => {
                                        send(AuthEvent::Log {
                                            msg: format!("未处理的 EAP type={}", t),
                                        });
                                    }
                                }
                            }
                            EAP_SUCCESS => {
                                // Success 信封解析
                                if !eap.edata.is_empty() && tlv::find_1311(&eap.edata).is_some() {
                                    let rep = tlv::parse_envelope(&eap.edata);
                                    if !rep.messages.is_empty() {
                                        for m in rep.messages {
                                            send(AuthEvent::ServerMessage { text: m });
                                        }
                                    }
                                    if !rep.user_info.is_empty() {
                                        send(AuthEvent::UserInfo {
                                            lines: rep.user_info,
                                        });
                                    }
                                    if !rep.credentials.is_empty() {
                                        send(AuthEvent::Credentials {
                                            hexes: rep.credentials,
                                        });
                                    }
                                }
                                let mut challenge = [0u8; 16];
                                let challenge_len = challenge.len().min(last_challenge_seed.len());
                                challenge[..challenge_len]
                                    .copy_from_slice(&last_challenge_seed[..challenge_len]);
                                if let Ok(mut session) = cfg.session_store.lock() {
                                    *session = Some(AuthSession {
                                        authenticator: last_authenticator,
                                        identity: cfg.identity.clone(),
                                        password: cfg.password.clone(),
                                        service: cfg.service.clone(),
                                        challenge,
                                    });
                                }
                                // 先通知 UI，再在后台续租，避免 ipconfig 阻塞成功状态。
                                send(AuthEvent::Success {
                                    dhcp_refreshed: cfg!(windows),
                                });
                                #[cfg(windows)]
                                std::thread::spawn(|| {
                                    refresh_dhcp();
                                });
                                return;
                            }
                            EAP_FAILURE => {
                                let reason = if !eap.edata.is_empty()
                                    && tlv::find_1311(&eap.edata).is_some()
                                {
                                    let rep = tlv::parse_envelope(&eap.edata);
                                    rep.messages.first().cloned()
                                } else {
                                    None
                                }
                                .unwrap_or_else(|| "用户名/密码错误或账号欠费".into());
                                send(AuthEvent::Failure { reason });
                                return;
                            }
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            Ok(None) => {
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                send(AuthEvent::Log {
                    msg: format!("收包错误: {}", e),
                });
                std::thread::sleep(Duration::from_millis(200));
            }
        }
    }
}

pub fn logoff(device: &str, mac_str: &str, session: Option<AuthSession>, tx: Sender<AuthEvent>) {
    let mac = parse_mac(mac_str).unwrap_or([0; 6]);
    let cap = match Cap::open(device) {
        Ok(c) => c,
        Err(e) => {
            let _ = tx.send(AuthEvent::LogoffFailure {
                reason: format!("打开网卡失败: {}", e),
            });
            return;
        }
    };
    let send_result = if let Some(session) = session {
        let client_check = crate::ruijie::random_client_check(true);
        let frame = build_ruijie_logoff(
            &session.authenticator,
            &mac,
            session.identity.as_bytes(),
            session.password.as_bytes(),
            &session.challenge,
            &session.service,
            &client_check,
        );
        let mut result = Ok(());
        for _ in 0..3 {
            if let Err(e) = cap.send(&frame) {
                result = Err(e);
                break;
            }
        }
        result
    } else {
        cap.send(&build_logoff(&mac))
    };
    if let Err(e) = send_result {
        let _ = tx.send(AuthEvent::LogoffFailure {
            reason: format!("发送下线报文失败: {}", e),
        });
        return;
    }
    let _ = tx.send(AuthEvent::Log {
        msg: "已发送 EAPOL-Logoff(下线)".into(),
    });

    let deadline = Instant::now() + Duration::from_millis(800);
    let mut confirmed = false;
    while Instant::now() < deadline {
        match cap.next() {
            Ok(Some(raw)) if is_eapol(&raw) && eapol_type(&raw) == EAPOL_PACKET => {
                if matches!(parse_eap(&raw), Some(eap) if eap.code == EAP_FAILURE) {
                    confirmed = true;
                    break;
                }
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    let _ = tx.send(AuthEvent::LoggedOff { confirmed });
}

#[cfg(windows)]
fn refresh_dhcp() {
    use std::os::windows::process::CommandExt;
    use std::process::Command;

    let mut command = Command::new("ipconfig");
    command.args(["/renew"]);
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let _ = command.output();
}

#[allow(dead_code)]
fn unused() {
    let _ = md5_multi(&[]);
}
