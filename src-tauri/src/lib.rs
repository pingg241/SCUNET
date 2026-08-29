// Tauri 应用主体: 命令注册 + 认证事件桥接

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod auth;
mod config;
mod eapol;
mod gbk;
mod md5;
#[cfg(windows)]
mod nic;
#[cfg(target_os = "linux")]
#[path = "nic_linux.rs"]
mod nic;
#[cfg(windows)]
mod npcap_setup;
#[cfg(target_os = "linux")]
#[path = "pcap_setup_linux.rs"]
mod npcap_setup;
mod ruijie;
mod tlv;
#[cfg(windows)]
mod wpcap;
#[cfg(target_os = "linux")]
#[path = "wpcap_linux.rs"]
mod wpcap;

use std::sync::mpsc;
use std::sync::{Arc, Mutex};

use tauri::{AppHandle, Emitter, Manager, State};

#[derive(Default)]
struct AppState {
    auth_thread: Mutex<Option<std::thread::JoinHandle<()>>>,
    auth_session: Arc<Mutex<Option<auth::AuthSession>>>,
}

#[tauri::command]
fn list_nics() -> Result<Vec<nic::Nic>, String> {
    let devs = wpcap::list_devices()?;
    let nics = nic::enumerate(&devs);
    if nics.is_empty() || nics.iter().all(|n| n.mac.is_empty()) {
        // AdminOnly 模式的 Npcap + 非管理员进程: 只能看到 Loopback
        let is_admin = is_elevated();
        if !is_admin {
            return Err(format!(
                "未发现可用网卡(当前非管理员权限, Npcap 处于 AdminOnly 模式时无法枚举)——请右键以管理员运行本程序"
            ));
        }
        return Err("未发现可用网卡, 请检查网线/驱动后重试".into());
    }
    Ok(nics)
}

/// 当前进程是否管理员
fn is_elevated() -> bool {
    #[cfg(windows)]
    {
        #[link(name = "advapi32")]
        extern "system" {
            fn AllocateAndInitializeSid(
                pidentifierauthority: *const u8,
                nsubauthoritycount: u8,
                n0: u32,
                n1: u32,
                n2: u32,
                n3: u32,
                n4: u32,
                n5: u32,
                n6: u32,
                n7: u32,
                psid: *mut *mut std::os::raw::c_void,
            ) -> i32;
            fn CheckTokenMembership(
                token: *mut std::os::raw::c_void,
                sid: *mut std::os::raw::c_void,
                ismember: *mut i32,
            ) -> i32;
            fn FreeSid(psid: *mut std::os::raw::c_void) -> *mut std::os::raw::c_void;
        }
        unsafe {
            // SECURITY_NT_AUTHORITY = {0,0,0,0,0,5}; DOMAIN_ALIAS_RID_ADMINS = 544
            let auth: [u8; 6] = [0, 0, 0, 0, 0, 5];
            let mut sid: *mut std::os::raw::c_void = std::ptr::null_mut();
            if AllocateAndInitializeSid(auth.as_ptr(), 2, 0, 544, 0, 0, 0, 0, 0, 0, &mut sid) == 0 {
                return false;
            }
            let mut member: i32 = 0;
            let ok =
                CheckTokenMembership(std::ptr::null_mut(), sid, &mut member) != 0 && member != 0;
            FreeSid(sid);
            ok
        }
    }
    #[cfg(not(windows))]
    {
        true
    }
}

#[tauri::command]
fn npcap_status() -> serde_json::Value {
    // 顺带做幂等释放(启动即可用)
    if let Err(e) = npcap_setup::extract_embedded() {
        eprintln!("释放内嵌组件失败: {}", e);
    }
    let mut st = npcap_setup::status();
    st["embedded_dir"] =
        serde_json::Value::String(npcap_setup::embedded_dir().display().to_string());
    st
}

#[tauri::command]
fn install_npcap() -> Result<String, String> {
    npcap_setup::install_driver()
}

#[tauri::command]
fn get_config() -> serde_json::Value {
    let mut c = config::load();
    let identity = if !c.identity_b64.is_empty() {
        config::decrypt_secret(&c.identity_b64)
            .ok()
            .unwrap_or_default()
    } else {
        c.identity.clone()
    };
    if c.identity_b64.is_empty() && !identity.is_empty() {
        if let Ok(encrypted) = config::encrypt_secret("identity", &identity) {
            c.identity_b64 = encrypted;
            c.identity.clear();
            let _ = config::save(&c);
        }
    }
    let (password, password_error) = if c.remember_password && !c.password_b64.is_empty() {
        match config::decrypt_secret(&c.password_b64) {
            Ok(password) => (password, false),
            Err(_) => (String::new(), true),
        }
    } else {
        (String::new(), false)
    };
    serde_json::json!({
        "identity": identity,
        "remember_password": c.remember_password,
        "password": password,
        "password_error": password_error,
        "nic_friendly": c.nic_friendly,
        "auto_connect": c.auto_connect,
    })
}

#[tauri::command]
fn save_config(
    identity: String,
    password: String,
    remember_password: bool,
    nic_friendly: String,
    auto_connect: bool,
) -> Result<(), String> {
    let mut c = config::load();
    c.identity = String::new();
    c.identity_b64 = if identity.is_empty() {
        config::delete_secret("identity");
        String::new()
    } else {
        config::encrypt_secret("identity", &identity)?
    };
    c.remember_password = remember_password;
    c.nic_friendly = nic_friendly;
    c.auto_connect = auto_connect;
    c.password_b64 = if remember_password && !password.is_empty() {
        config::encrypt_secret("password", &password)?
    } else {
        config::delete_secret("password");
        String::new()
    };
    config::save(&c)
}

/// 事件泵线程: 把 auth 的 mpsc 事件转成 Tauri 前端事件
fn event_pump(app: AppHandle, rx: mpsc::Receiver<auth::AuthEvent>) {
    while let Ok(e) = rx.recv() {
        let _ = app.emit("auth-event", &e);
        match e {
            auth::AuthEvent::Success { .. }
            | auth::AuthEvent::Failure { .. }
            | auth::AuthEvent::LoggedOff { .. }
            | auth::AuthEvent::LogoffFailure { .. }
            | auth::AuthEvent::Timeout { .. }
            | auth::AuthEvent::PeapUnsupported => break,
            _ => {}
        }
    }
}

#[tauri::command]
fn start_auth(
    state: State<AppState>,
    app: AppHandle,
    device: String,
    mac: String,
    identity: String,
    password: String,
    service: String,
    timeout: Option<u64>,
) -> Result<(), String> {
    let mut guard = state.auth_thread.lock().map_err(|_| "状态锁中毒")?;
    if let Some(t) = guard.take() {
        // 旧线程自行结束(Success/Failure/Timeout 后 return); 若还在跑则等待退出
        let _ = t.join();
    }
    let mac_arr: [u8; 6] = {
        let parts: Vec<&str> = mac.split(':').collect();
        if parts.len() != 6 {
            return Err("MAC 格式错误".into());
        }
        let mut m = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            m[i] = u8::from_str_radix(p, 16).map_err(|_| format!("MAC 字节非法: {}", p))?;
        }
        m
    };
    let (tx, rx) = mpsc::channel();
    let cfg = auth::AuthConfig {
        identity,
        password,
        service,
        mac: mac_arr,
        timeout_secs: timeout.unwrap_or(45),
        session_store: state.auth_session.clone(),
    };
    let dev = device.clone();
    let handle = std::thread::spawn(move || auth::run(&dev, cfg, tx));
    *guard = Some(handle);

    let app2 = app.clone();
    std::thread::spawn(move || event_pump(app2, rx));
    Ok(())
}

#[tauri::command]
fn do_logoff(
    state: State<AppState>,
    app: AppHandle,
    device: String,
    mac: String,
) -> Result<(), String> {
    let mut guard = state.auth_thread.lock().map_err(|_| "状态锁中毒")?;
    if let Some(t) = guard.take() {
        let _ = t.join();
    }
    let (tx, rx) = mpsc::channel();
    let session = state
        .auth_session
        .lock()
        .map_err(|_| "认证会话锁中毒")?
        .take();
    let dev = device.clone();
    let mac_str = mac.clone();
    std::thread::spawn(move || auth::logoff(&dev, &mac_str, session, tx));
    let app2 = app.clone();
    std::thread::spawn(move || event_pump(app2, rx));
    Ok(())
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
#[serde(rename_all = "camelCase")]
struct TrayState {
    online: bool,
    status_text: String,
}

struct TrayMenuState {
    status: tauri::menu::MenuItem<tauri::Wry>,
    uptime: tauri::menu::MenuItem<tauri::Wry>,
    connect: tauri::menu::MenuItem<tauri::Wry>,
    logoff: tauri::menu::MenuItem<tauri::Wry>,
    online_since: Mutex<Option<std::time::Instant>>,
}

fn uptime_text(seconds: u64) -> String {
    let hours = seconds / 3600;
    let minutes = seconds % 3600 / 60;
    let seconds = seconds % 60;
    format!("运行：{hours:02}:{minutes:02}:{seconds:02}")
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
    use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};

    tauri::Builder::default()
        // 必须最先注册：重复启动只唤醒已有窗口，不创建第二套托盘和认证状态。
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.unminimize();
                let _ = window.set_focus();
            }
        }))
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            list_nics,
            npcap_status,
            install_npcap,
            get_config,
            save_config,
            start_auth,
            do_logoff,
            set_tray_state,
        ])
        .setup(|app| {
            // 托盘: 状态信息 + 常用操作，双击显示窗口。
            let status = MenuItem::with_id(app, "status", "状态：未连接", false, None::<&str>)?;
            let uptime = MenuItem::with_id(app, "uptime", "运行：--:--:--", false, None::<&str>)?;
            let show = MenuItem::with_id(app, "show", "显示主窗口", true, None::<&str>)?;
            let connect = MenuItem::with_id(app, "connect", "连接", true, None::<&str>)?;
            let logoff = MenuItem::with_id(app, "logoff", "下线", false, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let separator1 = PredefinedMenuItem::separator(app)?;
            let separator2 = PredefinedMenuItem::separator(app)?;
            let separator3 = PredefinedMenuItem::separator(app)?;
            let menu = Menu::with_items(
                app,
                &[
                    &status,
                    &uptime,
                    &separator1,
                    &show,
                    &separator2,
                    &connect,
                    &logoff,
                    &separator3,
                    &quit,
                ],
            )?;

            app.manage(TrayMenuState {
                status: status.clone(),
                uptime: uptime.clone(),
                connect: connect.clone(),
                logoff: logoff.clone(),
                online_since: Mutex::new(None),
            });

            let app_handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
                let tray = app_handle.state::<TrayMenuState>();
                let seconds = tray
                    .online_since
                    .lock()
                    .ok()
                    .and_then(|since| since.as_ref().map(std::time::Instant::elapsed))
                    .map(|elapsed| elapsed.as_secs());
                if let Some(seconds) = seconds {
                    let _ = tray.uptime.set_text(uptime_text(seconds));
                }
            });

            let _tray = TrayIconBuilder::with_id("main")
                .icon(app.default_window_icon().unwrap().clone())
                .tooltip("川大网络认证")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| {
                    match event.id.as_ref() {
                        "show" => {
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                            }
                        }
                        "quit" => {
                            app.exit(0);
                        }
                        _ => {
                            // 转发给前端处理(connect/logoff 由 JS 调用现有逻辑)
                            if let Some(w) = app.get_webview_window("main") {
                                let _ = w.show();
                                let _ = w.set_focus();
                                let _ = w.emit("tray-action", event.id.as_ref());
                            }
                        }
                    }
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(w) = app.get_webview_window("main") {
                            let _ = w.show();
                            let _ = w.set_focus();
                        }
                    }
                })
                .build(app)?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // 关闭按钮 = 隐藏进托盘(不退出)
            if let tauri::WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}

/// 前端更新托盘状态(在线/离线 → tooltip 变化)
#[tauri::command]
fn set_tray_state(
    app: AppHandle,
    menu: State<TrayMenuState>,
    state: TrayState,
) -> Result<(), String> {
    let tip = if state.online {
        format!("川大网络认证 · 已连接 · {}", state.status_text)
    } else {
        format!("川大网络认证 · {}", state.status_text)
    };
    if let Some(tray) = app.tray_by_id("main") {
        let _ = tray.set_tooltip(Some(tip));
    }
    let status = if state.online {
        "状态：已连接"
    } else if state.status_text.contains("失败") || state.status_text.contains("超时") {
        "状态：连接异常"
    } else {
        "状态：未连接"
    };
    if let Ok(mut since) = menu.online_since.lock() {
        if state.online {
            since.get_or_insert_with(std::time::Instant::now);
        } else {
            *since = None;
        }
    }
    let _ = menu.status.set_text(status);
    let _ = menu.uptime.set_text(if state.online {
        uptime_text(0)
    } else {
        "运行：--:--:--".into()
    });
    let _ = menu.connect.set_enabled(!state.online);
    let _ = menu.logoff.set_enabled(state.online);
    Ok(())
}

// ---------------- examples/probe.rs 用的裸接口 ----------------

pub fn wpcap_probe() -> bool {
    wpcap::is_available()
}

pub fn wpcap_version() -> Option<String> {
    wpcap::library_version()
}

pub fn wpcap_devices() -> Result<Vec<wpcap::DevInfo>, String> {
    wpcap::list_devices()
}

pub fn nic_list(devs: &[wpcap::DevInfo]) -> Vec<nic::Nic> {
    nic::enumerate(devs)
}

#[doc(hidden)]
pub fn adapter_rows_debug() -> Vec<(String, String, String)> {
    crate::nic::debug_rows()
}

#[doc(hidden)]
pub fn reg_read_string_debug(subkey: &str, value: &str) -> Option<String> {
    crate::nic::reg_read_string(subkey, value)
}

#[doc(hidden)]
pub fn npcap_extract() -> Result<std::path::PathBuf, String> {
    npcap_setup::extract_embedded()
}

#[doc(hidden)]
pub fn npcap_driver_ready() -> bool {
    npcap_setup::driver_ready()
}
