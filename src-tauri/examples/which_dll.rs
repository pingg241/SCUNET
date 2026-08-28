use std::os::windows::ffi::OsStrExt;
#[link(name = "kernel32")]
extern "system" {
    fn GetModuleHandleW(name: *const u16) -> *mut std::os::raw::c_void;
    fn GetModuleFileNameW(h: *mut std::os::raw::c_void, buf: *mut u16, size: u32) -> u32;
}
fn module_path(name: &str) -> Option<String> {
    let w: Vec<u16> = std::ffi::OsStr::new(name)
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let h = GetModuleHandleW(w.as_ptr());
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 1024];
        let n = GetModuleFileNameW(h, buf.as_mut_ptr(), 1024);
        if n == 0 {
            return None;
        }
        Some(String::from_utf16_lossy(&buf[..n as usize]))
    }
}
fn main() {
    // 先触发加载
    let _ = scu_auth_lib::wpcap_version();
    for dll in ["wpcap.dll", "Packet.dll"] {
        match module_path(dll) {
            Some(p) => println!("{} -> {}", dll, p),
            None => println!("{} 未加载", dll),
        }
    }
}
