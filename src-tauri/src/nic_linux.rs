use serde::Serialize;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct Nic {
    pub pcap_name: String,
    pub friendly: String,
    pub description: String,
    pub mac: String,
    pub up: bool,
    pub wired: bool,
    pub auto_selected: bool,
}

#[derive(Clone, Copy)]
pub struct NetworkInfo {
    pub dhcp: bool,
    pub ip: [u8; 4],
    pub mask: [u8; 4],
    pub gateway: [u8; 4],
    pub ipv6_gateway: [u8; 16],
    pub ipv6_local: [u8; 16],
    pub ipv6_global: [u8; 16],
}

const BAD_NAMES: &[&str] = &[
    "lo",
    "docker",
    "veth",
    "virbr",
    "vmnet",
    "vbox",
    "tun",
    "tap",
    "vpn",
    "br-",
    "tailscale",
    "zt",
    "wg",
];

fn sysfs(interface: &str) -> PathBuf {
    Path::new("/sys/class/net").join(interface)
}

fn read_trimmed(path: impl AsRef<Path>) -> String {
    std::fs::read_to_string(path)
        .map(|value| value.trim().to_string())
        .unwrap_or_default()
}

fn mac_bytes(interface: &str) -> Option<[u8; 6]> {
    let text = read_trimmed(sysfs(interface).join("address"));
    let values = text
        .split(':')
        .map(|part| u8::from_str_radix(part, 16).ok())
        .collect::<Option<Vec<_>>>()?;
    values.try_into().ok()
}

fn mac_text(interface: &str) -> String {
    mac_bytes(interface)
        .map(|mac| {
            mac.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<Vec<_>>()
                .join(":")
        })
        .unwrap_or_default()
}

fn is_wired(interface: &str, description: &str) -> bool {
    let name = interface.to_ascii_lowercase();
    let description = description.to_ascii_lowercase();
    !BAD_NAMES
        .iter()
        .any(|bad| name.contains(bad) || description.contains(bad))
        && !sysfs(interface).join("wireless").exists()
}

pub fn enumerate(pcap_devs: &[crate::wpcap::DevInfo]) -> Vec<Nic> {
    let mut nics = pcap_devs
        .iter()
        .filter(|device| !device.name.is_empty() && sysfs(&device.name).exists())
        .map(|device| {
            let description = if device.description.is_empty() {
                device.name.clone()
            } else {
                device.description.clone()
            };
            Nic {
                pcap_name: device.name.clone(),
                friendly: device.name.clone(),
                description: description.clone(),
                mac: mac_text(&device.name),
                up: read_trimmed(sysfs(&device.name).join("operstate")) == "up",
                wired: is_wired(&device.name, &description),
                auto_selected: false,
            }
        })
        .collect::<Vec<_>>();

    nics.sort_by(|left, right| {
        right
            .wired
            .cmp(&left.wired)
            .then_with(|| right.up.cmp(&left.up))
            .then_with(|| left.friendly.cmp(&right.friendly))
    });
    if let Some(first) = nics.iter_mut().find(|nic| nic.wired && nic.up) {
        first.auto_selected = true;
    }
    nics
}

fn ip_json(arguments: &[&str]) -> Vec<serde_json::Value> {
    Command::new("ip")
        .args(arguments)
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| serde_json::from_slice(&output.stdout).ok())
        .unwrap_or_default()
}

fn interface_for_mac(mac: &[u8; 6]) -> Option<String> {
    std::fs::read_dir("/sys/class/net")
        .ok()?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .find(|interface| mac_bytes(interface).as_ref() == Some(mac))
}

fn ipv4_mask(prefix: u64) -> [u8; 4] {
    let prefix = prefix.min(32) as u32;
    let value = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    value.to_be_bytes()
}

pub fn network_info(mac: &[u8; 6]) -> Option<NetworkInfo> {
    let interface = interface_for_mac(mac)?;
    let addresses = ip_json(&["-j", "address", "show", "dev", &interface]);
    let routes = ip_json(&["-j", "route", "show", "default", "dev", &interface]);
    let routes6 = ip_json(&["-j", "-6", "route", "show", "default", "dev", &interface]);

    let mut result = NetworkInfo {
        dhcp: true,
        ip: [0; 4],
        mask: [0; 4],
        gateway: [0; 4],
        ipv6_gateway: [0; 16],
        ipv6_local: [0; 16],
        ipv6_global: [0; 16],
    };

    if let Some(rows) = addresses
        .first()
        .and_then(|row| row.get("addr_info"))
        .and_then(serde_json::Value::as_array)
    {
        for row in rows {
            let family = row.get("family").and_then(serde_json::Value::as_str);
            let local = row.get("local").and_then(serde_json::Value::as_str);
            match (family, local) {
                (Some("inet"), Some(value)) => {
                    if let Ok(address) = value.parse::<Ipv4Addr>() {
                        result.ip = address.octets();
                        result.mask = ipv4_mask(
                            row.get("prefixlen")
                                .and_then(serde_json::Value::as_u64)
                                .unwrap_or(0),
                        );
                        result.dhcp = row
                            .get("dynamic")
                            .and_then(serde_json::Value::as_bool)
                            .unwrap_or(true);
                    }
                }
                (Some("inet6"), Some(value)) => {
                    if let Ok(address) = value.parse::<Ipv6Addr>() {
                        let octets = address.octets();
                        if address.is_unicast_link_local() {
                            result.ipv6_local = octets;
                        } else if !address.is_loopback() {
                            result.ipv6_global = octets;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if let Some(value) = routes
        .first()
        .and_then(|row| row.get("gateway"))
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<Ipv4Addr>().ok())
    {
        result.gateway = value.octets();
    }
    if let Some(value) = routes6
        .first()
        .and_then(|row| row.get("gateway"))
        .and_then(serde_json::Value::as_str)
        .and_then(|value| value.parse::<Ipv6Addr>().ok())
    {
        result.ipv6_gateway = value.octets();
    }
    Some(result)
}

pub fn debug_rows() -> Vec<(String, String, String)> {
    std::fs::read_dir("/sys/class/net")
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .map(|name| (name.clone(), name.clone(), mac_text(&name)))
        .collect()
}

pub fn reg_read_string(_subkey: &str, _value: &str) -> Option<String> {
    None
}
