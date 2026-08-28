fn main() {
    // 输出到文件, 供提权运行后检查
    let mut out = String::new();
    out.push_str("== pcap devices ==\n");
    match scu_auth_lib::wpcap_devices() {
        Ok(devs) => {
            out.push_str(&format!("count: {}\n", devs.len()));
            for d in &devs {
                out.push_str(&format!("  {} | {}\n", d.name, d.description));
            }
        }
        Err(e) => out.push_str(&format!("enum fail: {}\n", e)),
    }
    out.push_str("== filtered nics ==\n");
    if let Ok(devs) = scu_auth_lib::wpcap_devices() {
        for n in scu_auth_lib::nic_list(&devs) {
            out.push_str(&format!(
                "  {} | {} | mac={} | wired={}\n",
                n.friendly, n.description, n.mac, n.wired
            ));
        }
    }
    std::fs::write(r"C:\ProgramData\scu-auth\nic-debug.txt", &out).unwrap();
    println!("{}", out);
}
