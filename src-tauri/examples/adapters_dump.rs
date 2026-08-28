#[link(name = "iphlpapi")]
extern "system" {
    fn GetAdaptersInfo(info: *mut std::os::raw::c_void, size: *mut u32) -> u32;
}
fn main() {
    unsafe {
        let mut size: u32 = 0;
        GetAdaptersInfo(std::ptr::null_mut(), &mut size);
        let mut buf = vec![0u8; size as usize];
        GetAdaptersInfo(buf.as_mut_ptr() as *mut _, &mut size);
        for (i, b) in buf.iter().take(48).enumerate() {
            if i % 16 == 0 {
                println!();
                print!("{:04x}:", i);
            }
            print!(" {:02x}", b);
        }
        println!();
        // '{' 位置
        for (i, &b) in buf.iter().take(64).enumerate() {
            if b == b'{' {
                println!("'{{' at {}", i);
                break;
            }
        }
        // 指针大小
        println!("ptr size = {}", std::mem::size_of::<*mut u8>());
    }
}
