use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=swift/PassLumaMacSecurity.swift");

    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os == "macos" {
        build_swift_security_bridge();
    }

    tauri_build::build();
}

fn build_swift_security_bridge() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR not set"));
    let manifest_dir =
        PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR not set"));
    let swift_src = manifest_dir.join("swift").join("PassLumaMacSecurity.swift");
    let obj_path = out_dir.join("PassLumaMacSecurity.o");
    let lib_path = out_dir.join("libPassLumaMacSecurity.a");

    let target_arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_else(|_| "arm64".to_string());
    let swift_arch = match target_arch.as_str() {
        "aarch64" => "arm64",
        other => other,
    };
    let swift_target = format!("{swift_arch}-apple-macosx13.0");

    let sdk_output = Command::new("xcrun")
        .args(["--sdk", "macosx", "--show-sdk-path"])
        .output()
        .expect("Failed to locate macOS SDK via xcrun");
    assert!(
        sdk_output.status.success(),
        "xcrun --show-sdk-path failed: {}",
        String::from_utf8_lossy(&sdk_output.stderr)
    );
    let sdk_path = String::from_utf8(sdk_output.stdout)
        .expect("Non-UTF8 SDK path")
        .trim()
        .to_string();

    let status = Command::new("xcrun")
        .args([
            "swiftc",
            "-emit-object",
            "-parse-as-library",
            "-O",
            "-target",
            &swift_target,
            "-sdk",
            &sdk_path,
            swift_src.to_str().expect("Invalid swift source path"),
            "-o",
            obj_path.to_str().expect("Invalid object output path"),
        ])
        .status()
        .expect("Failed to invoke xcrun swiftc");
    assert!(status.success(), "swiftc compilation of PassLumaMacSecurity.swift failed");

    let ar_status = Command::new("ar")
        .args([
            "rcs",
            lib_path.to_str().expect("Invalid archive output path"),
            obj_path.to_str().expect("Invalid object path"),
        ])
        .status()
        .expect("Failed to invoke ar");
    assert!(ar_status.success(), "ar failed creating libPassLumaMacSecurity.a");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=PassLumaMacSecurity");
    println!("cargo:rustc-link-search=native=/usr/lib/swift");

    // Link Apple Swift toolchain libraries if present in Xcode
    if let Ok(toolchain_out) = Command::new("xcrun")
        .args(["--find", "swiftc"])
        .output()
    {
        if toolchain_out.status.success() {
            let swiftc_path = PathBuf::from(
                String::from_utf8_lossy(&toolchain_out.stdout).trim(),
            );
            if let Some(lib_dir) = swiftc_path
                .parent()
                .and_then(|p| p.parent())
                .map(|p| p.join("lib").join("swift").join("macosx"))
            {
                if lib_dir.exists() {
                    println!("cargo:rustc-link-search=native={}", lib_dir.display());
                }
            }
        }
    }

    for framework in [
        "Foundation",
        "AppKit",
        "AuthenticationServices",
        "Security",
        "LocalAuthentication",
        "CryptoKit",
    ] {
        println!("cargo:rustc-link-lib=framework={framework}");
    }
}
