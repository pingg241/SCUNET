// 验证内嵌释放 + 从 ProgramData 加载 DLL(模拟全新机器)
fn main() {
    match scu_auth_lib::npcap_extract() {
        Ok(dir) => println!("[1] 释放到: {}", dir.display()),
        Err(e) => {
            println!("[1] 释放失败: {}", e);
            return;
        }
    }
    println!("[2] 驱动就绪: {}", scu_auth_lib::npcap_driver_ready());
    println!("[3] DLL 可用: {}", scu_auth_lib::wpcap_probe());
    match scu_auth_lib::wpcap_version() {
        Some(v) => println!("[4] 版本: {}", v),
        None => println!("[4] 版本不可用"),
    }
    match scu_auth_lib::wpcap_devices() {
        Ok(d) => println!("[5] 设备数: {}", d.len()),
        Err(e) => println!("[5] 枚举失败: {}", e),
    }
}
