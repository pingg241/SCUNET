// 逐步排查: OpenKey 的返回码
use std::os::windows::ffi::OsStrExt;

#[link(name = "advapi32")]
extern "system" {
    fn RegOpenKeyExW(
        hkey: *mut std::os::raw::c_void,
        subkey: *const u16,
        reserved: u32,
        access: u32,
        result: *mut *mut std::os::raw::c_void,
    ) -> i32;
    fn RegQueryValueExW(
        hkey: *mut std::os::raw::c_void,
        name: *const u16,
        reserved: *mut u32,
        kind: *mut u32,
        data: *mut u8,
        size: *mut u32,
    ) -> i32;
    fn RegCloseKey(hkey: *mut std::os::raw::c_void) -> i32;
}

fn main() {
    let sub = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\{D16DB06F-FFAA-48B0-ABDD-EEA2471FCEB9}\Connection";
    let val = "Name";
    let subw: Vec<u16> = std::ffi::OsStr::new(sub)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let valw: Vec<u16> = std::ffi::OsStr::new(val)
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let hklm: *mut std::os::raw::c_void = 0x8000_0002usize as *mut _; // HKEY_LOCAL_MACHINE
        let mut hkey: *mut std::os::raw::c_void = std::ptr::null_mut();
        let rc = RegOpenKeyExW(hklm, subw.as_ptr(), 0, 0x20019 | 0x0100, &mut hkey);
        println!("RegOpenKeyExW rc={}", rc);
        if rc == 0 {
            let mut kind: u32 = 0;
            let mut size: u32 = 0;
            let null_lp: *mut u32 = std::ptr::null_mut();
            let rc2 = RegQueryValueExW(
                hkey,
                valw.as_ptr(),
                null_lp,
                &mut kind,
                std::ptr::null_mut(),
                &mut size,
            );
            println!(
                "RegQueryValueExW(size) rc={} kind={} size={}",
                rc2, kind, size
            );
            if rc2 == 0 && size > 0 {
                let mut buf = vec![0u8; size as usize];
                let rc3 = RegQueryValueExW(
                    hkey,
                    valw.as_ptr(),
                    null_lp,
                    &mut kind,
                    buf.as_mut_ptr(),
                    &mut size,
                );
                println!("RegQueryValueExW(data) rc={}", rc3);
                let wide: Vec<u16> = buf[..size as usize]
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .collect();
                let s: String = String::from_utf16_lossy(&wide);
                println!("Name = {:?}", s);
            }
            RegCloseKey(hkey);
        }
    }
}
