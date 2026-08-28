// GBK → UTF-8 解码(无外部 crate): 利用 Windows API MultiByteToWideChar

#[cfg(windows)]
pub fn decode(data: &[u8]) -> String {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    unsafe {
        // 936 = GBK
        let len = MultiByteToWideChar(
            936,
            0,
            data.as_ptr() as *const i8,
            data.len() as i32,
            std::ptr::null_mut(),
            0,
        );
        if len <= 0 {
            return String::from_utf8_lossy(data).into_owned();
        }
        let mut buf = vec![0u16; len as usize];
        MultiByteToWideChar(
            936,
            0,
            data.as_ptr() as *const i8,
            data.len() as i32,
            buf.as_mut_ptr(),
            len,
        );
        OsString::from_wide(&buf).to_string_lossy().into_owned()
    }
}

#[cfg(windows)]
pub fn encode(text: &str) -> Vec<u8> {
    let wide: Vec<u16> = text.encode_utf16().collect();
    unsafe {
        let len = WideCharToMultiByte(
            936,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            std::ptr::null_mut(),
            0,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        if len <= 0 {
            return text.as_bytes().to_vec();
        }
        let mut buf = vec![0u8; len as usize];
        WideCharToMultiByte(
            936,
            0,
            wide.as_ptr(),
            wide.len() as i32,
            buf.as_mut_ptr() as *mut i8,
            len,
            std::ptr::null(),
            std::ptr::null_mut(),
        );
        buf
    }
}

#[cfg(windows)]
#[link(name = "kernel32")]
extern "system" {
    fn MultiByteToWideChar(
        cp: u32,
        flags: u32,
        src: *const i8,
        srclen: i32,
        dst: *mut u16,
        dstlen: i32,
    ) -> i32;
    fn WideCharToMultiByte(
        cp: u32,
        flags: u32,
        src: *const u16,
        srclen: i32,
        dst: *mut i8,
        dstlen: i32,
        default_char: *const i8,
        used_default: *mut i32,
    ) -> i32;
}

#[cfg(target_os = "linux")]
pub fn decode(data: &[u8]) -> String {
    let (value, _, _) = encoding_rs::GBK.decode(data);
    value.into_owned()
}

#[cfg(target_os = "linux")]
pub fn encode(text: &str) -> Vec<u8> {
    let (value, _, _) = encoding_rs::GBK.encode(text);
    value.into_owned()
}
