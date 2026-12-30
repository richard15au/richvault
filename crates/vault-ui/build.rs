use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=assets/richvault.ico");
    println!("cargo:rerun-if-changed=assets/richvault.rc");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "windows" {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let res_obj = out_dir.join("richvault_res.o");

    let windres = if Command::new("x86_64-w64-mingw32-windres")
        .arg("--version")
        .output()
        .is_ok()
    {
        "x86_64-w64-mingw32-windres"
    } else {
        "windres"
    };

    let status = Command::new(windres)
        .args([
            "-I",
            "assets",
            "-i",
            "assets/richvault.rc",
            "-o",
            res_obj.to_str().unwrap(),
            "-O",
            "coff",
        ])
        .status()
        .expect("failed to invoke windres to embed richvault.ico");

    assert!(status.success(), "windres failed to compile richvault.rc");
    println!("cargo:rustc-link-arg={}", res_obj.display());
}
