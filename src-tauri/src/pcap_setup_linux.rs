use std::path::PathBuf;

pub fn embedded_dir() -> PathBuf {
    PathBuf::new()
}

pub fn extract_embedded() -> Result<PathBuf, String> {
    Ok(PathBuf::new())
}

pub fn driver_ready() -> bool {
    crate::wpcap::is_available()
}

pub fn status() -> serde_json::Value {
    let version = crate::wpcap::library_version().unwrap_or_default();
    serde_json::json!({
        "present": !version.is_empty(),
        "dll_ready": !version.is_empty(),
        "driver_ready": !version.is_empty(),
        "version": version,
        "platform": "linux"
    })
}

pub fn install_driver() -> Result<String, String> {
    Err("Linux 请通过系统包管理器安装 libpcap（Ubuntu/Debian: sudo apt install libpcap0.8）".into())
}
