// wpcap.dll 动态加载层 —— 不链接任何 pcap 库, 运行时 LoadLibrary
// 探测顺序:
//   0. %ProgramData%\scu-auth\npcap\     ← 内嵌释放目录(免安装!)
//   1. %WINDIR%\System32\Npcap\           (Npcap 默认安装位置, x64)
//   2. %WINDIR%\System32\                 (WinPcap / Npcap 兼容模式)
//   3. 应用目录旁的 wpcap.dll
// 注意: wpcap.dll 依赖同目录 Packet.dll, 必须先以绝对路径预载
//       Packet.dll, 再载 wpcap.dll(经典顺序加载技巧)。

use std::ffi::CString;
use std::sync::OnceLock;

type CChar = *const std::os::raw::c_char;

// pcap C API 签名
pub type PcapT = *mut std::os::raw::c_void;
pub type PcapIfT = *mut std::os::raw::c_void;

#[allow(non_snake_case)]
pub struct Wpcap {
    pub pcap_findalldevs: unsafe extern "C" fn(*mut *mut PcapIfT, *mut i8) -> i32,
    pub pcap_freealldevs: unsafe extern "C" fn(*mut PcapIfT),
    pub pcap_open_live: unsafe extern "C" fn(*const i8, i32, i32, i32, *mut i8) -> PcapT,
    pub pcap_close: unsafe extern "C" fn(PcapT),
    pub pcap_sendpacket: unsafe extern "C" fn(PcapT, *const u8, i32) -> i32,
    pub pcap_next_ex: unsafe extern "C" fn(PcapT, *mut *const PcapPkthdr, *mut *const u8) -> i32,
    pub pcap_setmintocopy: unsafe extern "C" fn(PcapT, i32) -> i32,
    pub pcap_geterr: unsafe extern "C" fn(PcapT) -> CChar,
    pub pcap_lib_version: unsafe extern "C" fn() -> CChar,
}

#[repr(C)]
#[allow(non_snake_case)]
pub struct PcapPkthdr {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub caplen: u32,
    pub len: u32,
}

#[repr(C)]
#[allow(non_snake_case)]
pub struct PcapIf {
    pub next: *mut PcapIf,
    pub name: *mut i8,
    pub description: *mut i8,
    pub addresses: *mut std::os::raw::c_void,
    pub flags: u32,
}

const SNAPLEN: i32 = 1600;
const PROMISCUOUS: i32 = 1;
const READ_TIMEOUT_MS: i32 = 200;

static WPCAP: OnceLock<Result<Wpcap, String>> = OnceLock::new();

fn candidate_dirs() -> Vec<std::path::PathBuf> {
    let mut dirs = Vec::new();
    // 0. 内嵌释放目录(免安装模式)
    dirs.push(crate::npcap_setup::embedded_dir());
    if let Ok(windir) = std::env::var("WINDIR") {
        let w = std::path::PathBuf::from(&windir);
        if cfg!(target_arch = "x86_64") {
            dirs.push(w.join("System32").join("Npcap"));
            dirs.push(w.join("System32"));
        } else {
            dirs.push(w.join("SysWOW64").join("Npcap"));
            dirs.push(w.join("SysWOW64"));
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(d) = exe.parent() {
            dirs.push(d.to_path_buf());
        }
    }
    dirs
}

unsafe fn load() -> Result<Wpcap, String> {
    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryA(name: *const i8) -> *mut std::os::raw::c_void;
        fn GetProcAddress(
            h: *mut std::os::raw::c_void,
            name: *const i8,
        ) -> *mut std::os::raw::c_void;
    }

    let dirs = candidate_dirs();
    for d in &dirs {
        if d.join("wpcap.dll").exists() {
            // 预载 Packet.dll(同目录, Npcap 模式下 wpcap 依赖它)
            let packet = d.join("Packet.dll");
            if packet.exists() {
                let c = CString::new(packet.to_string_lossy().as_bytes()).unwrap();
                LoadLibraryA(c.as_ptr());
            }
            let c = CString::new(d.join("wpcap.dll").to_string_lossy().as_bytes()).unwrap();
            let h = LoadLibraryA(c.as_ptr());
            if !h.is_null() {
                // 取函数指针
                macro_rules! sym {
                    ($h:expr, $name:expr) => {{
                        let n = CString::new($name).unwrap();
                        std::mem::transmute(GetProcAddress($h, n.as_ptr()))
                    }};
                }
                let w = Wpcap {
                    pcap_findalldevs: sym!(h, "pcap_findalldevs"),
                    pcap_freealldevs: sym!(h, "pcap_freealldevs"),
                    pcap_open_live: sym!(h, "pcap_open_live"),
                    pcap_close: sym!(h, "pcap_close"),
                    pcap_sendpacket: sym!(h, "pcap_sendpacket"),
                    pcap_next_ex: sym!(h, "pcap_next_ex"),
                    pcap_setmintocopy: sym!(h, "pcap_setmintocopy"),
                    pcap_geterr: sym!(h, "pcap_geterr"),
                    pcap_lib_version: sym!(h, "pcap_lib_version"),
                };
                return Ok(w);
            }
        }
    }
    Err("未找到可加载的 wpcap.dll(需要 Npcap)".into())
}

pub fn probe_dirs() -> Vec<std::path::PathBuf> {
    candidate_dirs()
        .into_iter()
        .filter(|d| d.join("wpcap.dll").exists())
        .collect()
}

pub fn is_available() -> bool {
    !probe_dirs().is_empty()
}

/// 返回可读的 pcap 库版本(探测用)
pub fn library_version() -> Option<String> {
    init().ok().map(|w| unsafe {
        let p = (w.pcap_lib_version)();
        if p.is_null() {
            "unknown".into()
        } else {
            std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
        }
    })
}

pub fn init() -> Result<&'static Wpcap, String> {
    if let Some(v) = WPCAP.get() {
        return v.as_ref().map_err(|e| e.clone());
    }
    let res = unsafe { load() };
    WPCAP.get_or_init(|| res).as_ref().map_err(|e| e.clone())
}

pub struct Cap {
    handle: PcapT,
    _lib: &'static Wpcap,
}

unsafe impl Send for Cap {}

impl Cap {
    pub fn open(device: &str) -> Result<Cap, String> {
        let lib = init()?;
        let cname = CString::new(device).map_err(|_| "设备名含 NUL".to_string())?;
        let mut errbuf = [0i8; 256];
        unsafe {
            let h = (lib.pcap_open_live)(
                cname.as_ptr(),
                SNAPLEN,
                PROMISCUOUS,
                READ_TIMEOUT_MS,
                errbuf.as_mut_ptr(),
            );
            if h.is_null() {
                let e = std::ffi::CStr::from_ptr(errbuf.as_ptr())
                    .to_string_lossy()
                    .into_owned();
                return Err(format!("pcap_open_live 失败: {}", e));
            }
            // EAPOL 报文很小且稀疏，必须即时交付，不能等待内核攒满大块数据。
            (lib.pcap_setmintocopy)(h, 0);
            Ok(Cap {
                handle: h,
                _lib: lib,
            })
        }
    }

    pub fn send(&self, frame: &[u8]) -> Result<(), String> {
        unsafe {
            let r = (self._lib.pcap_sendpacket)(self.handle, frame.as_ptr(), frame.len() as i32);
            if r != 0 {
                let p = (self._lib.pcap_geterr)(self.handle);
                let e = if p.is_null() {
                    "unknown".into()
                } else {
                    std::ffi::CStr::from_ptr(p).to_string_lossy().into_owned()
                };
                return Err(e);
            }
            Ok(())
        }
    }

    /// 非阻塞取一帧; Ok(None) = 本周期无包
    pub fn next(&self) -> Result<Option<Vec<u8>>, String> {
        unsafe {
            let mut hdr: *const PcapPkthdr = std::ptr::null();
            let mut data: *const u8 = std::ptr::null();
            // pcap_next_ex 循环读到超时(返回 0)为止 —— open_live 已设 200ms 超时
            let r = (self._lib.pcap_next_ex)(self.handle, &mut hdr, &mut data);
            match r {
                1 => {
                    if hdr.is_null() || data.is_null() {
                        return Ok(None);
                    }
                    let n = (*hdr).caplen as usize;
                    if n == 0 || n > 65535 {
                        return Ok(None);
                    }
                    Ok(Some(std::slice::from_raw_parts(data, n).to_vec()))
                }
                0 => Ok(None),  // 超时
                -2 => Ok(None), // EOF
                _ => Err("pcap_next_ex 错误".into()),
            }
        }
    }
}

impl Drop for Cap {
    fn drop(&mut self) {
        unsafe { (self._lib.pcap_close)(self.handle) };
    }
}

pub struct DevInfo {
    pub name: String,        // pcap 设备名(\Device\NPF_{GUID})
    pub description: String, // 网卡描述
}

pub fn list_devices() -> Result<Vec<DevInfo>, String> {
    let lib = init()?;
    unsafe {
        let mut all: *mut PcapIfT = std::ptr::null_mut();
        let mut errbuf = [0i8; 256];
        let r = (lib.pcap_findalldevs)(&mut all, errbuf.as_mut_ptr());
        if r != 0 {
            let e = std::ffi::CStr::from_ptr(errbuf.as_ptr())
                .to_string_lossy()
                .into_owned();
            return Err(format!("pcap_findalldevs 失败: {}", e));
        }
        let mut out = Vec::new();
        let mut cur = all as *mut PcapIf;
        while !cur.is_null() {
            let ifc = &*cur;
            let name = if ifc.name.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(ifc.name)
                    .to_string_lossy()
                    .into_owned()
            };
            let desc = if ifc.description.is_null() {
                String::new()
            } else {
                std::ffi::CStr::from_ptr(ifc.description)
                    .to_string_lossy()
                    .into_owned()
            };
            out.push(DevInfo {
                name,
                description: desc,
            });
            cur = ifc.next;
        }
        (lib.pcap_freealldevs)(all);
        Ok(out)
    }
}
