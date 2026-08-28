// 配置存储 —— JSON 于 %APPDATA%\scu-auth\config.json
// 密码用 Windows DPAPI(CryptProtectData)加密, 与登录用户绑定

use std::path::PathBuf;

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct StoredConfig {
    pub identity: String,     // 旧版本明文字段，仅用于迁移
    pub identity_b64: String, // DPAPI 加密后的账号
    pub remember_password: bool,
    pub password_b64: String, // DPAPI 加密后 base64
    pub nic_friendly: String, // 记住的网卡
    pub auto_connect: bool,
}

impl Default for StoredConfig {
    fn default() -> Self {
        StoredConfig {
            identity: String::new(),
            identity_b64: String::new(),
            remember_password: false,
            password_b64: String::new(),
            nic_friendly: String::new(),
            auto_connect: false,
        }
    }
}

pub fn config_dir() -> PathBuf {
    #[cfg(windows)]
    {
        let base = std::env::var("APPDATA").unwrap_or_else(|_| ".".into());
        return PathBuf::from(base).join("scu-auth");
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(base) = std::env::var("XDG_CONFIG_HOME") {
            return PathBuf::from(base).join("scu-auth");
        }
        let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
        PathBuf::from(home).join(".config").join("scu-auth")
    }
}

pub fn config_path() -> PathBuf {
    config_dir().join("config.json")
}

pub fn load() -> StoredConfig {
    let p = config_path();
    if !p.exists() {
        return StoredConfig::default();
    }
    match std::fs::read_to_string(&p) {
        Ok(s) => serde_json::from_str(&s).unwrap_or_default(),
        Err(_) => StoredConfig::default(),
    }
}

pub fn save(cfg: &StoredConfig) -> Result<(), String> {
    let dir = config_dir();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let s = serde_json::to_string_pretty(cfg).map_err(|e| e.to_string())?;
    std::fs::write(config_path(), s).map_err(|e| e.to_string())
}

// ---------------- DPAPI ----------------

#[cfg(windows)]
#[link(name = "crypt32")]
extern "system" {
    fn CryptProtectData(
        data_in: *const Blob,
        name: *const u16,
        optional_entropy: *const Blob,
        reserved: *const std::os::raw::c_void,
        prompt_struct: *const std::os::raw::c_void,
        flags: u32,
        data_out: *mut Blob,
    ) -> i32;
    fn CryptUnprotectData(
        data_in: *const Blob,
        name: *mut *mut u16,
        optional_entropy: *const Blob,
        reserved: *const std::os::raw::c_void,
        prompt_struct: *const std::os::raw::c_void,
        flags: u32,
        data_out: *mut Blob,
    ) -> i32;
}

#[cfg(windows)]
#[repr(C)]
struct Blob {
    cb_size: u32,
    pb_data: *mut u8,
}

#[cfg(windows)]
fn dpapi_protect(plain: &[u8]) -> Result<Vec<u8>, String> {
    let mut in_blob = Blob {
        cb_size: plain.len() as u32,
        pb_data: plain.as_ptr() as *mut u8,
    };
    let mut out_blob = Blob {
        cb_size: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptProtectData(
            &mut in_blob,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("CryptProtectData 失败".into());
    }
    let out =
        unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_size as usize).to_vec() };
    unsafe { free_blob(&out_blob) };
    Ok(out)
}

#[cfg(windows)]
fn dpapi_unprotect(cipher: &[u8]) -> Result<Vec<u8>, String> {
    let mut in_blob = Blob {
        cb_size: cipher.len() as u32,
        pb_data: cipher.as_ptr() as *mut u8,
    };
    let mut out_blob = Blob {
        cb_size: 0,
        pb_data: std::ptr::null_mut(),
    };
    let ok = unsafe {
        CryptUnprotectData(
            &mut in_blob,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err("CryptUnprotectData 失败(可能换过用户)".into());
    }
    let out =
        unsafe { std::slice::from_raw_parts(out_blob.pb_data, out_blob.cb_size as usize).to_vec() };
    unsafe { free_blob(&out_blob) };
    Ok(out)
}

#[cfg(windows)]
unsafe fn free_blob(b: &Blob) {
    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h: *mut std::os::raw::c_void) -> *mut std::os::raw::c_void;
    }
    if !b.pb_data.is_null() {
        LocalFree(b.pb_data as *mut _);
    }
}

#[cfg(windows)]
pub fn encrypt_secret(_slot: &str, value: &str) -> Result<String, String> {
    let c = dpapi_protect(value.as_bytes())?;
    Ok(b64_encode(&c))
}

#[cfg(windows)]
pub fn decrypt_secret(reference: &str) -> Result<String, String> {
    let c = b64_decode(reference)?;
    let p = dpapi_unprotect(&c)?;
    String::from_utf8(p).map_err(|_| "密码非 UTF-8".into())
}

#[cfg(windows)]
pub fn delete_secret(_slot: &str) {}

#[cfg(target_os = "linux")]
pub fn encrypt_secret(slot: &str, value: &str) -> Result<String, String> {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let mut child = Command::new("secret-tool")
        .args([
            "store",
            "--label",
            "川大网络认证",
            "application",
            "edu.scu.auth",
            "slot",
            slot,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("无法启动 secret-tool: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("无法写入 Secret Service")?
        .write_all(value.as_bytes())
        .map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
    }
    Ok(format!("secret-service:{slot}"))
}

#[cfg(target_os = "linux")]
pub fn decrypt_secret(reference: &str) -> Result<String, String> {
    use std::process::Command;

    if let Some(slot) = reference.strip_prefix("secret-service:") {
        let output = Command::new("secret-tool")
            .args(["lookup", "application", "edu.scu.auth", "slot", slot])
            .output()
            .map_err(|e| format!("无法启动 secret-tool: {e}"))?;
        if !output.status.success() {
            return Err(String::from_utf8_lossy(&output.stderr).trim().to_string());
        }
        return String::from_utf8(output.stdout)
            .map(|value| {
                value
                    .trim_end_matches(|c| c == '\r' || c == '\n')
                    .to_string()
            })
            .map_err(|_| "Secret Service 返回内容不是 UTF-8".into());
    }

    // 兼容早期 Linux 开发版的 Base64 配置；下次保存会迁移到 Secret Service。
    let value = b64_decode(reference)?;
    String::from_utf8(value).map_err(|_| "无法读取旧配置".into())
}

#[cfg(target_os = "linux")]
pub fn delete_secret(slot: &str) {
    let _ = std::process::Command::new("secret-tool")
        .args(["clear", "application", "edu.scu.auth", "slot", slot])
        .status();
}

// ---------------- base64(零依赖) ----------------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn b64_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn b64_decode(s: &str) -> Result<Vec<u8>, String> {
    fn val(c: u8) -> Result<u32, String> {
        Ok(match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => return Err(format!("非法 base64 字符 {}", c as char)),
        })
    }
    let clean: Vec<u8> = s
        .bytes()
        .filter(|&b| b != b'=' && b != b'\r' && b != b'\n' && b != b' ')
        .collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        let mut n: u32 = 0;
        for (i, &c) in chunk.iter().enumerate() {
            n |= val(c)? << (18 - i * 6);
        }
        match chunk.len() {
            4 => out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8, n as u8]),
            3 => out.extend_from_slice(&[(n >> 16) as u8, (n >> 8) as u8]),
            2 => out.push((n >> 16) as u8),
            _ => return Err("base64 长度非法".into()),
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn b64_roundtrip() {
        for s in [
            "",
            "f",
            "fo",
            "foo",
            "foob",
            "fooba",
            "foobar",
            "密码测试123",
        ] {
            let e = b64_encode(s.as_bytes());
            let d = b64_decode(&e).unwrap();
            assert_eq!(d, s.as_bytes(), "roundtrip failed for {:?}", s);
        }
    }

    #[cfg(windows)]
    #[test]
    fn dpapi_roundtrip() {
        let encrypted = encrypt_secret("test", "账号与密码测试123").unwrap();
        assert_ne!(encrypted, "账号与密码测试123");
        assert_eq!(decrypt_secret(&encrypted).unwrap(), "账号与密码测试123");
    }
}
