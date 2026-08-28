// 独立探测: 验证 wpcap 动态加载 + 网卡枚举(不启动 GUI)
fn main() {
    println!("== wpcap 探测 ==");
    println!("present: {}", scu_auth_lib::wpcap_probe());
    match scu_auth_lib::wpcap_version() {
        Some(v) => println!("version: {}", v),
        None => println!("version: 不可用"),
    }
    match scu_auth_lib::wpcap_devices() {
        Ok(devs) => {
            println!("设备数: {}", devs.len());
            for d in devs.iter().take(10) {
                println!("  {} | {}", d.name, d.description);
            }
        }
        Err(e) => println!("枚举失败: {}", e),
    }
}
