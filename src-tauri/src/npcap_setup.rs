// Npcap 全内嵌自举 —— wpcap.dll / Packet.dll / npcap.sys / NPFInstall.exe / npcap.inf
// 全部 include_bytes! 编进 exe(约 1.2MB), 首次运行释放到 %ProgramData%\scu-auth\npcap\。
// - DLL: 直接从释放目录绝对路径动态加载(免安装、免管理员)
// - 驱动: 检查 npcap 服务; 缺失时 UAC 提权运行 NPFInstall.exe -i -n(一次)

use std::path::PathBuf;

// x64 Npcap 1.88 官方分发文件(来自安装器, 仅本机使用)
static WPCAP_DLL: &[u8] = include_bytes!("../resources/npcap/wpcap.dll");
static PACKET_DLL: &[u8] = include_bytes!("../resources/npcap/Packet.dll");
static NPF_INSTALL_EXE: &[u8] = include_bytes!("../resources/npcap/NPFInstall.exe");
static NPCAP_SYS: &[u8] = include_bytes!("../resources/npcap/npcap.sys");
static NPCAP_INF: &[u8] = include_bytes!("../resources/npcap/npcap.inf");

/// 内嵌组件释放目录(全局可写, 无需管理员)
pub fn embedded_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
    PathBuf::from(base).join("scu-auth").join("npcap")
}

/// 释放内嵌文件(幂等, 每次启动调用; 文件已存在且大小一致则跳过写入)
pub fn extract_embedded() -> Result<PathBuf, String> {
    let dir = embedded_dir();
    std::fs::create_dir_all(&dir).map_err(|e| format!("创建 {} 失败: {}", dir.display(), e))?;
    let files: &[(&str, &[u8])] = &[
        ("wpcap.dll", WPCAP_DLL),
        ("Packet.dll", PACKET_DLL),
        ("NPFInstall.exe", NPF_INSTALL_EXE),
        ("npcap.sys", NPCAP_SYS),
        ("npcap.inf", NPCAP_INF),
    ];
    for (name, data) in files {
        let p = dir.join(name);
        let need = match std::fs::metadata(&p) {
            Ok(m) => m.len() != data.len() as u64,
            Err(_) => true,
        };
        if need {
            std::fs::write(&p, data).map_err(|e| format!("释放 {} 失败: {}", name, e))?;
        }
    }
    Ok(dir)
}

// ---------------- 驱动服务检测 ----------------

#[link(name = "advapi32")]
extern "system" {
    fn OpenSCManagerW(
        machine: *const u16,
        database: *const u16,
        access: u32,
    ) -> *mut std::os::raw::c_void;
    fn OpenServiceW(
        scm: *mut std::os::raw::c_void,
        name: *const u16,
        access: u32,
    ) -> *mut std::os::raw::c_void;
    fn QueryServiceStatus(svc: *mut std::os::raw::c_void, status: *mut ServiceStatus) -> i32;
    fn CloseServiceHandle(h: *mut std::os::raw::c_void) -> i32;
}

#[repr(C)]
struct ServiceStatus {
    service_type: u32,
    current_state: u32,
    controls_accepted: u32,
    win32_exit_code: u32,
    service_specific_exit_code: u32,
    check_point: u32,
    wait_hint: u32,
}

const SERVICE_RUNNING: u32 = 4;

fn service_running(name: &str) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let name_w: Vec<u16> = std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), 0x0001); // SC_MANAGER_CONNECT
        if scm.is_null() {
            return false;
        }
        let svc = OpenServiceW(scm, name_w.as_ptr(), 0x0004); // SERVICE_QUERY_STATUS
        if svc.is_null() {
            CloseServiceHandle(scm);
            return false;
        }
        let mut st = ServiceStatus {
            service_type: 0,
            current_state: 0,
            controls_accepted: 0,
            win32_exit_code: 0,
            service_specific_exit_code: 0,
            check_point: 0,
            wait_hint: 0,
        };
        let ok = QueryServiceStatus(svc, &mut st) != 0 && st.current_state == SERVICE_RUNNING;
        CloseServiceHandle(svc);
        CloseServiceHandle(scm);
        ok
    }
}

/// 驱动是否就绪(npcap = Npcap, NPF = WinPcap)
pub fn driver_ready() -> bool {
    service_running("npcap") || service_running("NPF")
}

/// 状态总览(UI 用)
pub fn status() -> serde_json::Value {
    let (dll_ok, ver) = match crate::wpcap::library_version() {
        Some(v) => (true, v),
        None => (crate::wpcap::is_available(), String::new()),
    };
    serde_json::json!({
        "present": dll_ok && driver_ready(),
        "dll_ready": dll_ok,
        "driver_ready": driver_ready(),
        "version": ver,
    })
}

/// UAC 提权安装驱动(NPFInstall -i -n), 返回提示文本
#[cfg(windows)]
pub fn install_driver() -> Result<String, String> {
    let dir = extract_embedded()?;
    let exe = dir.join("NPFInstall.exe");
    if !exe.exists() {
        return Err("NPFInstall.exe 释放失败".into());
    }

    #[link(name = "shell32")]
    extern "system" {
        fn ShellExecuteW(
            hwnd: *mut std::os::raw::c_void,
            op: *const u16,
            file: *const u16,
            params: *const u16,
            dir: *const u16,
            show: i32,
        ) -> isize;
    }
    use std::os::windows::ffi::OsStrExt;

    let op: Vec<u16> = std::ffi::OsStr::new("runas")
        .encode_wide()
        .chain(Some(0))
        .collect();
    let file: Vec<u16> = exe.as_os_str().encode_wide().chain(Some(0)).collect();
    let params_str = "-i -n".to_string(); // 安装 LWF 驱动 + 隐藏控制台窗口
    let params: Vec<u16> = std::ffi::OsStr::new(&params_str)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let dir_w: Vec<u16> = dir.as_os_str().encode_wide().chain(Some(0)).collect();

    let r = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            op.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            dir_w.as_ptr(),
            0,
        )
    };
    if r <= 32 {
        return Err(format!("提权启动失败(用户取消了 UAC? code={})", r));
    }
    Ok("驱动安装已启动, 完成后请点击「刷新状态」".into())
}

#[cfg(not(windows))]
pub fn install_driver() -> Result<String, String> {
    Err("非 Windows 平台".into())
}
