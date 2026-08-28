// 网卡枚举与选择 —— 依据 docs/04(462DF0 逆向)但修复官方 bug:
// 只选物理有线网卡(描述不含排除关键词, 再剔除无线/虚拟)。
// 名称/MAC 全部走 Win32 API(UTF-16), 不依赖子进程编码。

use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct Nic {
    pub pcap_name: String,   // \Device\NPF_{...}
    pub friendly: String,    // "以太网"
    pub description: String, // "Realtek Gaming GbE..."
    pub mac: String,         // "d0:ad:08:a0:39:7c"
    pub up: bool,
    pub wired: bool,         // 物理有线
    pub auto_selected: bool, // 自动选择结果
}

// 462DF0 的过滤关键词 + 无线/虚拟排除(Windows 常见描述)
const DESC_BAD: &[&str] = &[
    "wan",
    "ras",
    "netpas",
    "pseudo",
    "video",
    "miniport",
    "wifi",
    "wi-fi",
    "wireless",
    "802.11",
    "wlan",
    "bluetooth",
    "vmware",
    "virtualbox",
    "virtual",
    "tap",
    "loopback",
    "vpn",
    "hyper-v",
    "docker",
    "kernel debug",
];

fn desc_is_bad(desc: &str) -> bool {
    let d = desc.to_lowercase();
    DESC_BAD.iter().any(|k| d.contains(k))
}

// ---------------- Win32: IP_ADAPTER_INFO ----------------

#[repr(C)]
#[allow(non_snake_case)]
struct IpAdapterInfo {
    Next: *mut IpAdapterInfo, // x64: 8 字节指针
    ComboIndex: u32,          // @8
    AdapterName: [u8; 260],   // @12, 实测 Description @272 = 12+260
    Description: [u8; 132],   // @272, 实测 AddressLength @404 = 272+132
    AddressLength: u32,       // @404
    Address: [u8; 8],         // @408 (实测 MAC @408)
    Index: u32,
    Type: u32,
    DhcpEnabled: u32,
    CurrentIpAddress: *mut u8,
    IpAddressList: IpAddrString,
    GatewayList: IpAddrString,
    DhcpServer: IpAddrString,
    HaveWins: u32,
    PrimaryWinsServer: IpAddrString,
    SecondaryWinsServer: IpAddrString,
    LeaseObtained: i32,
    LeaseExpires: i32,
}

#[repr(C)]
#[allow(non_snake_case)]
struct IpAddrString {
    Next: *mut IpAddrString,
    IpAddress: IpAddressString,
    Mask: IpAddressString,
    Context: u32,
}

#[repr(C)]
#[allow(non_snake_case)]
struct IpAddressString {
    String: [u8; 4 * 4],
}

#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersInfo(info: *mut IpAdapterInfo, size: *mut u32) -> u32;
}

struct AdapterRow {
    adapter_name: String, // 注册表键名(GUID 串)
    description: String,
    mac: String,
    dhcp: bool,
    ip: [u8; 4],
    mask: [u8; 4],
    gateway: [u8; 4],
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

fn ipv4(value: &IpAddressString) -> [u8; 4] {
    let end = value
        .String
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(value.String.len());
    let text = String::from_utf8_lossy(&value.String[..end]);
    let mut result = [0u8; 4];
    for (i, part) in text.split('.').take(4).enumerate() {
        result[i] = part.parse().unwrap_or(0);
    }
    result
}

fn adapters_info() -> Vec<AdapterRow> {
    unsafe {
        let mut size: u32 = 0;
        GetAdaptersInfo(std::ptr::null_mut(), &mut size);
        if size == 0 || size > 1 << 22 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size as usize];
        let head = buf.as_mut_ptr() as *mut IpAdapterInfo;
        let rc = GetAdaptersInfo(head, &mut size);
        if rc != 0 {
            return Vec::new();
        }
        let mut out = Vec::new();
        let mut cur = head;
        while !cur.is_null() {
            let a = &*cur;
            let name_end = a.AdapterName.iter().position(|&b| b == 0).unwrap_or(0);
            let adapter_name = String::from_utf8_lossy(&a.AdapterName[..name_end]).into_owned();
            let desc_end = a.Description.iter().position(|&b| b == 0).unwrap_or(0);
            let description = crate::gbk::decode(&a.Description[..desc_end]);
            let mac = if (4..=8).contains(&a.AddressLength) {
                a.Address[..a.AddressLength as usize]
                    .iter()
                    .map(|b| format!("{:02x}", b))
                    .collect::<Vec<_>>()
                    .join(":")
            } else {
                String::new()
            };
            out.push(AdapterRow {
                adapter_name,
                description,
                mac,
                dhcp: a.DhcpEnabled != 0,
                ip: ipv4(&a.IpAddressList.IpAddress),
                mask: ipv4(&a.IpAddressList.Mask),
                gateway: ipv4(&a.GatewayList.IpAddress),
            });
            cur = a.Next;
        }
        out
    }
}

pub fn network_info(mac: &[u8; 6]) -> Option<NetworkInfo> {
    let target = mac
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect::<Vec<_>>()
        .join(":");
    let ipv6 = ipv6_info(mac);
    adapters_info()
        .into_iter()
        .find(|a| a.mac.eq_ignore_ascii_case(&target))
        .map(|a| NetworkInfo {
            dhcp: a.dhcp,
            ip: a.ip,
            mask: a.mask,
            gateway: a.gateway,
            ipv6_gateway: ipv6.0,
            ipv6_local: ipv6.1,
            ipv6_global: ipv6.2,
        })
}

fn ipv6_info(mac: &[u8; 6]) -> ([u8; 16], [u8; 16], [u8; 16]) {
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_INCLUDE_GATEWAYS, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET6, AF_UNSPEC, SOCKET_ADDRESS};

    unsafe fn address(value: &SOCKET_ADDRESS) -> Option<[u8; 16]> {
        if value.lpSockaddr.is_null() || (*value.lpSockaddr).sa_family != AF_INET6 {
            return None;
        }
        let sockaddr =
            value.lpSockaddr as *const windows_sys::Win32::Networking::WinSock::SOCKADDR_IN6;
        Some((*sockaddr).sin6_addr.u.Byte)
    }

    unsafe {
        let mut size = 0u32;
        GetAdaptersAddresses(
            AF_UNSPEC as u32,
            GAA_FLAG_INCLUDE_GATEWAYS,
            std::ptr::null(),
            std::ptr::null_mut(),
            &mut size,
        );
        if size == 0 || size > 1 << 22 {
            return ([0; 16], [0; 16], [0; 16]);
        }
        let mut buffer = vec![0u8; size as usize];
        let head = buffer.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        if GetAdaptersAddresses(
            AF_UNSPEC as u32,
            GAA_FLAG_INCLUDE_GATEWAYS,
            std::ptr::null(),
            head,
            &mut size,
        ) != 0
        {
            return ([0; 16], [0; 16], [0; 16]);
        }

        let mut adapter = head;
        while !adapter.is_null() {
            let item = &*adapter;
            if item.PhysicalAddressLength == 6 && item.PhysicalAddress[..6] == mac[..] {
                let mut gateway = [0u8; 16];
                let mut local = [0u8; 16];
                let mut global = [0u8; 16];

                let gateway_row = item.FirstGatewayAddress;
                if !gateway_row.is_null() {
                    gateway = address(&(*gateway_row).Address).unwrap_or_default();
                }

                let mut unicast = item.FirstUnicastAddress;
                while !unicast.is_null() {
                    if let Some(ip) = address(&(*unicast).Address) {
                        if ip[0] == 0xfe && ip[1] == 0x80 {
                            local = ip;
                        } else if ip != [0; 16]
                            && ip != [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
                        {
                            global = ip;
                        }
                    }
                    unicast = (*unicast).Next;
                }
                return (gateway, local, global);
            }
            adapter = item.Next;
        }
    }
    ([0; 16], [0; 16], [0; 16])
}

// ---------------- Win32: 注册表读连接名(UTF-16) ----------------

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

// HKEY_LOCAL_MACHINE 的真实句柄值(Win32 预定义句柄)
const HKEY_LOCAL_MACHINE: *mut std::os::raw::c_void = 0x8000_0002usize as *mut _;
const KEY_READ: u32 = 0x20019;
const KEY_WOW64_64KEY: u32 = 0x0100;

pub fn reg_read_string(subkey: &str, value: &str) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    let sub: Vec<u16> = std::ffi::OsStr::new(subkey)
        .encode_wide()
        .chain(Some(0))
        .collect();
    let val: Vec<u16> = std::ffi::OsStr::new(value)
        .encode_wide()
        .chain(Some(0))
        .collect();
    unsafe {
        let mut hkey: *mut std::os::raw::c_void = std::ptr::null_mut();
        // 网络连接注册表在 64 位视图
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            sub.as_ptr(),
            0,
            KEY_READ | KEY_WOW64_64KEY,
            &mut hkey,
        ) != 0
        {
            return None;
        }
        let mut kind: u32 = 0;
        let mut size: u32 = 0;
        let null_lp: *mut u32 = std::ptr::null_mut();
        if RegQueryValueExW(
            hkey,
            val.as_ptr(),
            null_lp,
            &mut kind,
            std::ptr::null_mut(),
            &mut size,
        ) != 0
            || size == 0
        {
            RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        if RegQueryValueExW(
            hkey,
            val.as_ptr(),
            null_lp,
            &mut kind,
            buf.as_mut_ptr(),
            &mut size,
        ) != 0
        {
            RegCloseKey(hkey);
            return None;
        }
        RegCloseKey(hkey);
        if kind == 1 {
            // REG_SZ UTF-16, 去掉结尾 NUL
            let wide: Vec<u16> = buf[..size as usize]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            let wide: Vec<u16> = wide.into_iter().take_while(|&c| c != 0).collect();
            return Some(String::from_utf16_lossy(&wide));
        }
        None
    }
}

/// \Device\NPF_{GUID} → GUID 串
fn guid_of(pcap_name: &str) -> String {
    pcap_name.trim_start_matches("\\Device\\NPF_").to_string()
}

/// 注册表: Connection\Name(连接名, 如"以太网") + DriverDesc
fn lookup_conn(guid: &str) -> Option<String> {
    let key = format!(
        r"SYSTEM\CurrentControlSet\Control\Network\{{4D36E972-E325-11CE-BFC1-08002BE10318}}\{}\Connection",
        guid
    );
    reg_read_string(&key, "Name")
}

/// 注册表: Class\{4D36E972...}\<编号>\DriverDesc —— 用 AdapterName(=GUID)反查
fn lookup_class_desc(guid: &str) -> Option<String> {
    // 遍历 class 键开销大; 用 adapters_info 的 Description 代替即可
    let _ = guid;
    None
}

/// 枚举并排序: 物理有线优先; auto 标记第一张有线
pub fn enumerate(pcap_devs: &[crate::wpcap::DevInfo]) -> Vec<Nic> {
    let adapters = adapters_info();

    let mut nics: Vec<Nic> = pcap_devs
        .iter()
        .filter(|d| !d.name.is_empty())
        .map(|d| {
            let guid = guid_of(&d.name);
            let is_loopback = d.name.contains("Loopback");

            // 从 GetAdaptersInfo 找同 GUID 的行(pcap 名尾部 GUID = AdapterName)
            let row = adapters
                .iter()
                .find(|a| a.adapter_name.eq_ignore_ascii_case(&guid));

            let friendly = lookup_conn(&guid)
                .unwrap_or_else(|| row.map(|r| r.description.clone()).unwrap_or_default());
            let description = if !d.description.is_empty() {
                d.description.clone()
            } else {
                row.map(|r| r.description.clone()).unwrap_or_default()
            };
            let mac = row
                .map(|r| r.mac.clone())
                .filter(|m| !m.is_empty())
                .unwrap_or_default();

            let bad = is_loopback
                || desc_is_bad(&description)
                || desc_is_bad(&friendly)
                || row.map(|r| desc_is_bad(&r.description)).unwrap_or(false);

            let up = !mac.is_empty();
            Nic {
                pcap_name: d.name.clone(),
                friendly,
                description,
                mac,
                up,
                wired: !bad,
                auto_selected: false,
            }
        })
        .filter(|n| !n.friendly.is_empty() || !n.description.is_empty())
        .collect();

    // 排序: wired 优先, 其余按名序
    nics.sort_by(|a, b| {
        b.wired
            .cmp(&a.wired)
            .then_with(|| a.friendly.cmp(&b.friendly))
    });
    if let Some(first) = nics.iter_mut().find(|n| n.wired) {
        first.auto_selected = true;
    }
    nics
}

#[allow(dead_code)]
fn unused_lookup(desc: &str) -> Option<String> {
    lookup_class_desc(desc)
}

#[doc(hidden)]
pub fn debug_rows() -> Vec<(String, String, String)> {
    adapters_info()
        .into_iter()
        .map(|a| (a.adapter_name, a.description, a.mac))
        .collect()
}
