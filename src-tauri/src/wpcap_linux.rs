use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_uchar, c_void};

type PcapT = *mut c_void;

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut c_void,
    flags: u32,
}

#[repr(C)]
struct PcapPkthdr {
    ts: libc::timeval,
    caplen: u32,
    len: u32,
}

#[link(name = "pcap")]
unsafe extern "C" {
    fn pcap_findalldevs(devices: *mut *mut PcapIf, errbuf: *mut c_char) -> c_int;
    fn pcap_freealldevs(devices: *mut PcapIf);
    fn pcap_open_live(
        device: *const c_char,
        snaplen: c_int,
        promiscuous: c_int,
        timeout_ms: c_int,
        errbuf: *mut c_char,
    ) -> PcapT;
    fn pcap_close(handle: PcapT);
    fn pcap_sendpacket(handle: PcapT, data: *const c_uchar, size: c_int) -> c_int;
    fn pcap_next_ex(
        handle: PcapT,
        header: *mut *const PcapPkthdr,
        data: *mut *const c_uchar,
    ) -> c_int;
    fn pcap_geterr(handle: PcapT) -> *const c_char;
    fn pcap_lib_version() -> *const c_char;
}

pub struct DevInfo {
    pub name: String,
    pub description: String,
}

pub fn list_devices() -> Result<Vec<DevInfo>, String> {
    unsafe {
        let mut devices = std::ptr::null_mut();
        let mut errbuf = [0i8; 256];
        if pcap_findalldevs(&mut devices, errbuf.as_mut_ptr()) != 0 {
            return Err(CStr::from_ptr(errbuf.as_ptr())
                .to_string_lossy()
                .into_owned());
        }
        let mut result = Vec::new();
        let mut current = devices;
        while !current.is_null() {
            let item = &*current;
            let name = if item.name.is_null() {
                String::new()
            } else {
                CStr::from_ptr(item.name).to_string_lossy().into_owned()
            };
            let description = if item.description.is_null() {
                String::new()
            } else {
                CStr::from_ptr(item.description)
                    .to_string_lossy()
                    .into_owned()
            };
            result.push(DevInfo { name, description });
            current = item.next;
        }
        pcap_freealldevs(devices);
        Ok(result)
    }
}

pub fn library_version() -> Option<String> {
    unsafe {
        let value = pcap_lib_version();
        (!value.is_null()).then(|| CStr::from_ptr(value).to_string_lossy().into_owned())
    }
}

pub fn is_available() -> bool {
    library_version().is_some()
}

pub fn probe_dirs() -> Vec<std::path::PathBuf> {
    Vec::new()
}

pub struct Cap {
    handle: PcapT,
}

unsafe impl Send for Cap {}

impl Cap {
    pub fn open(device: &str) -> Result<Self, String> {
        let device = CString::new(device).map_err(|_| "网卡名含 NUL".to_string())?;
        let mut errbuf = [0i8; 256];
        let handle = unsafe { pcap_open_live(device.as_ptr(), 1600, 1, 200, errbuf.as_mut_ptr()) };
        if handle.is_null() {
            let detail = unsafe { CStr::from_ptr(errbuf.as_ptr()) }
                .to_string_lossy()
                .into_owned();
            return Err(format!(
                "打开网卡失败: {detail}。请为程序授予 CAP_NET_RAW/CAP_NET_ADMIN"
            ));
        }
        Ok(Self { handle })
    }

    pub fn send(&self, frame: &[u8]) -> Result<(), String> {
        let result = unsafe { pcap_sendpacket(self.handle, frame.as_ptr(), frame.len() as i32) };
        if result == 0 {
            Ok(())
        } else {
            Err(self.error())
        }
    }

    pub fn next(&self) -> Result<Option<Vec<u8>>, String> {
        unsafe {
            let mut header = std::ptr::null();
            let mut data = std::ptr::null();
            match pcap_next_ex(self.handle, &mut header, &mut data) {
                1 if !header.is_null() && !data.is_null() => {
                    let size = (*header).caplen as usize;
                    if size == 0 || size > 65_535 {
                        return Ok(None);
                    }
                    Ok(Some(std::slice::from_raw_parts(data, size).to_vec()))
                }
                0 | -2 => Ok(None),
                _ => Err(self.error()),
            }
        }
    }

    fn error(&self) -> String {
        unsafe {
            let value = pcap_geterr(self.handle);
            if value.is_null() {
                "libpcap 未知错误".into()
            } else {
                CStr::from_ptr(value).to_string_lossy().into_owned()
            }
        }
    }
}

impl Drop for Cap {
    fn drop(&mut self) {
        unsafe { pcap_close(self.handle) };
    }
}
