fn main() {
    let mut attributes = tauri_build::Attributes::new();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        println!("cargo:rerun-if-changed=app.manifest");
        let manifest = std::path::Path::new("app.manifest");
        // MSVC link.exe 默认注入 /MANIFESTUAC:level='asInvoker', 与外部清单的
        // requireAdministrator 冲突(LNK1327) → 显式关掉 UAC 默认段, 只用我们的清单
        if manifest.exists() {
            println!("cargo:rustc-link-arg-bins=/MANIFESTUAC:NO");
            println!("cargo:rustc-link-arg-bins=/MANIFEST:EMBED");
            println!(
                "cargo:rustc-link-arg-bins=/MANIFESTINPUT:{}",
                manifest.canonicalize().unwrap().display()
            );
        }
        attributes = attributes
            .windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    }
    tauri_build::try_build(attributes).expect("failed to run tauri-build");
}
