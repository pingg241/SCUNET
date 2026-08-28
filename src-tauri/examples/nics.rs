// 验证完整网卡管线: pcap 设备 → 友好名/MAC/有线判定
fn main() {
    match scu_auth_lib::wpcap_devices() {
        Ok(devs) => {
            for n in scu_auth_lib::nic_list(&devs) {
                println!(
                    "{} | {} | mac={} | wired={} | auto={}",
                    n.friendly, n.description, n.mac, n.wired, n.auto_selected
                );
            }
        }
        Err(e) => println!("枚举失败: {}", e),
    }
}
