fn main() {
    println!("== 设备原始枚举 ==");
    match scu_auth_lib::wpcap_devices() {
        Ok(devs) => {
            println!("pcap 设备数: {}", devs.len());
            for d in &devs {
                println!("  [{}] {}", d.name, d.description);
            }
        }
        Err(e) => println!("枚举失败: {}", e),
    }
    println!("\n== 过滤后的网卡 ==");
    if let Ok(devs) = scu_auth_lib::wpcap_devices() {
        for n in scu_auth_lib::nic_list(&devs) {
            println!("  {} | mac={} | wired={}", n.friendly, n.mac, n.wired);
        }
    }
}
