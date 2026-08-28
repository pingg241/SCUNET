// 终极验证: 用 SetDllDirectory 隔离, 只从 ProgramData 加载 wpcap
fn main() {
    // 直接以绝对路径从 ProgramData 载入 —— wpcap::init 的候选目录第一个就是它
    match scu_auth_lib::wpcap_version() {
        Some(v) => println!("isolated load OK: {}", v),
        None => println!("load FAILED"),
    }
}
