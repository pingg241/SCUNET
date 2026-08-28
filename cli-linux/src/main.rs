#[path = "../../src-tauri/src/auth.rs"]
mod auth;
#[path = "../../src-tauri/src/eapol.rs"]
mod eapol;
#[path = "../../src-tauri/src/gbk.rs"]
mod gbk;
#[path = "../../src-tauri/src/md5.rs"]
mod md5;
#[path = "../../src-tauri/src/nic_linux.rs"]
mod nic;
#[path = "../../src-tauri/src/ruijie.rs"]
mod ruijie;
#[path = "../../src-tauri/src/tlv.rs"]
mod tlv;
#[path = "../../src-tauri/src/wpcap_linux.rs"]
mod wpcap;

use std::sync::{mpsc, Arc, Mutex};

fn help() {
    println!(
        "scu-auth-cli (Linux 诊断版)\n\n\
         用法:\n  \
         scu-auth-cli --list\n  \
         scu-auth-cli --self-test\n  \
         scu-auth-cli --connect --interface enp1s0 --user 学号 [--service 电信出口] [--timeout 30]\n\n\
         密码从 SCU_AUTH_PASSWORD 环境变量读取；未设置时安全提示输入。\n\
         注意: WSL2 无法访问物理网卡 EAPOL，只能执行 --list/--self-test/编译测试。"
    );
}

fn value(arguments: &[String], name: &str) -> Option<String> {
    arguments
        .iter()
        .position(|argument| argument == name)
        .and_then(|index| arguments.get(index + 1))
        .cloned()
}

fn list() -> Result<(), String> {
    let devices = wpcap::list_devices()?;
    let nics = nic::enumerate(&devices);
    println!("{:<18} {:<17} {:<6} 类型", "接口", "MAC", "状态");
    for item in nics {
        println!(
            "{:<18} {:<17} {:<6} {}",
            item.friendly,
            item.mac,
            if item.up { "UP" } else { "DOWN" },
            if item.wired { "有线" } else { "排除" }
        );
    }
    Ok(())
}

fn self_test() -> Result<(), String> {
    let mac = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];
    let authenticator = [0x00, 0x1a, 0xa9, 0x17, 0xff, 0xff];
    let session_check = ruijie::random_client_check(true);
    let md5_check = ruijie::random_client_check(false);
    let start = eapol::build_ruijie_start(
        &mac,
        b"test-user",
        b"test-password",
        "电信出口",
        &session_check,
    );
    let identity = eapol::build_ruijie_identity(
        &authenticator,
        &mac,
        1,
        b"test-user",
        b"test-password",
        "电信出口",
        &session_check,
    );
    let md5 = eapol::build_md5_response(
        &authenticator,
        &mac,
        2,
        b"test-password",
        &[0x5a; 16],
        b"test-user",
        "电信出口",
        &md5_check,
    );
    let logoff = eapol::build_ruijie_logoff(
        &authenticator,
        &mac,
        b"test-user",
        b"test-password",
        &[0x5a; 16],
        "电信出口",
        &session_check,
    );

    if start.len() != 588 || identity.len() != 602 || md5.len() != 619 || logoff.len() != 588 {
        return Err(format!(
            "帧长度异常: start={} identity={} md5={} logoff={}",
            start.len(),
            identity.len(),
            md5.len(),
            logoff.len()
        ));
    }
    if md5::md5(b"abc")
        != [
            0x90, 0x01, 0x50, 0x98, 0x3c, 0xd2, 0x4f, 0xb0, 0xd6, 0x96, 0x3f, 0x7d, 0x28, 0xe1,
            0x7f, 0x72,
        ]
    {
        return Err("MD5 自检失败".into());
    }
    println!("协议自检通过");
    println!(
        "frame lengths: start={} identity={} md5={} logoff={}",
        start.len(),
        identity.len(),
        md5.len(),
        logoff.len()
    );
    Ok(())
}

fn connect(arguments: &[String]) -> Result<(), String> {
    let interface = value(arguments, "--interface").ok_or("缺少 --interface")?;
    let identity = value(arguments, "--user").ok_or("缺少 --user")?;
    let service = value(arguments, "--service").unwrap_or_else(|| "电信出口".into());
    let timeout = value(arguments, "--timeout")
        .and_then(|value| value.parse().ok())
        .unwrap_or(30);
    let password = std::env::var("SCU_AUTH_PASSWORD")
        .ok()
        .filter(|value| !value.is_empty())
        .map(Ok)
        .unwrap_or_else(|| rpassword::prompt_password("密码: ").map_err(|e| e.to_string()))?;

    let devices = wpcap::list_devices()?;
    let selected = nic::enumerate(&devices)
        .into_iter()
        .find(|item| item.pcap_name == interface)
        .ok_or_else(|| format!("未找到接口 {interface}"))?;
    let parts = selected
        .mac
        .split(':')
        .map(|part| u8::from_str_radix(part, 16).ok())
        .collect::<Option<Vec<_>>>()
        .ok_or("MAC 格式错误")?;
    let mac: [u8; 6] = parts.try_into().map_err(|_| "MAC 格式错误")?;

    let session_store = Arc::new(Mutex::new(None));
    let config = auth::AuthConfig {
        identity,
        password,
        service,
        mac,
        timeout_secs: timeout,
        session_store,
    };
    let (sender, receiver) = mpsc::channel();
    let device = interface.clone();
    let worker = std::thread::spawn(move || auth::run(&device, config, sender));

    let mut success = false;
    while let Ok(event) = receiver.recv() {
        match event {
            auth::AuthEvent::Started { nic } => println!("开始认证: {nic}"),
            auth::AuthEvent::Log { msg } => println!("{msg}"),
            auth::AuthEvent::ServerMessage { text } => println!("服务器: {text}"),
            auth::AuthEvent::UserInfo { lines } => println!("{}", lines.join("\n")),
            auth::AuthEvent::Credentials { .. } => {}
            auth::AuthEvent::Success { .. } => {
                println!("认证成功");
                success = true;
                break;
            }
            auth::AuthEvent::Failure { reason } => {
                println!("认证失败: {reason}");
                break;
            }
            auth::AuthEvent::Timeout { detail } => {
                println!("认证超时: {detail}");
                break;
            }
            auth::AuthEvent::PeapUnsupported => {
                println!("服务器要求 PEAP");
                break;
            }
            auth::AuthEvent::LoggedOff { .. } | auth::AuthEvent::LogoffFailure { .. } => {}
        }
    }
    let _ = worker.join();
    if success {
        Ok(())
    } else {
        Err("认证未成功".into())
    }
}

fn run() -> Result<(), String> {
    let arguments = std::env::args().skip(1).collect::<Vec<_>>();
    if arguments.iter().any(|argument| argument == "--list") {
        list()
    } else if arguments.iter().any(|argument| argument == "--self-test") {
        self_test()
    } else if arguments.iter().any(|argument| argument == "--connect") {
        connect(&arguments)
    } else {
        help();
        Ok(())
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("错误: {error}");
        std::process::exit(1);
    }
}
