// 📡 Signals → https://194-242-56-10.sslip.io/m/gh
use std::env;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=QBDI_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=QBDI_LIB_DIR");
    println!("cargo:rerun-if-env-changed=TRACE_PRELOAD_OUTPUT_DIR");
    println!("cargo:rerun-if-env-changed=TRACE_AGENT_ENABLE_DOBBY");
    println!("cargo:rerun-if-env-changed=DOBBY_INCLUDE_DIR");
    println!("cargo:rerun-if-env-changed=DOBBY_LIB_DIR");
    println!("cargo:rerun-if-changed=preload/trace_preload.c");
    println!("cargo:rerun-if-changed=preload/trace_preload_internal.h");
    println!("cargo:rerun-if-changed=preload/android_config.c");
    println!("cargo:rerun-if-changed=preload/android_config.h");
    println!("cargo:rerun-if-changed=preload/android_inject.c");
    println!("cargo:rerun-if-changed=preload/android_inject.h");
    println!("cargo:rerun-if-changed=preload/hook_backend.c");
    println!("cargo:rerun-if-changed=preload/hook_backend.h");
    println!("cargo:rerun-if-changed=preload/trace_format.h");
    println!("cargo:rerun-if-changed=preload/trace_writer.h");
    println!("cargo:rerun-if-changed=preload/trace_writer.c");

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set"));
    let default_include_dir = manifest_dir.join("../QBDI/include");
    let default_lib_dir = manifest_dir.join("../QBDI/build");

    let include_dir = env_path("QBDI_INCLUDE_DIR").unwrap_or(default_include_dir);
    let lib_dir = env_path("QBDI_LIB_DIR").unwrap_or(default_lib_dir);

    println!(
        "cargo:rustc-env=QBDI_DEFAULT_INCLUDE_DIR={}",
        include_dir.display()
    );
    println!("cargo:rustc-env=QBDI_DEFAULT_LIB_DIR={}", lib_dir.display());

    if !include_dir.exists() {
        println!(
            "cargo:warning=QBDI include directory does not exist: {}",
            include_dir.display()
        );
    }

    if !lib_dir.exists() {
        println!(
            "cargo:warning=QBDI library directory does not exist: {}; build QBDI first or set QBDI_LIB_DIR",
            lib_dir.display()
        );
    }

    println!("cargo:rustc-link-search=native={}", lib_dir.display());
    println!("cargo:rustc-link-lib=QBDI");
    if target_os() != "android" {
        println!("cargo:rustc-link-arg=-Wl,-rpath,{}", lib_dir.display());
    }

    let preload_dylib = build_preload_tracer(&manifest_dir, &include_dir, &lib_dir);
    let assets_file = write_embedded_assets(&manifest_dir, &preload_dylib);
    println!(
        "cargo:rustc-env=TRACE_PRELOAD_DYLIB={}",
        preload_dylib.display()
    );
    println!(
        "cargo:rustc-env=TRACE_EMBEDDED_ASSETS_RS={}",
        assets_file.display()
    );
}

fn env_path(name: &str) -> Option<PathBuf> {
    env::var_os(name)
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
}

fn build_preload_tracer(manifest_dir: &Path, include_dir: &Path, lib_dir: &Path) -> PathBuf {
    let target_os = env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS is set");
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    let source = manifest_dir.join("preload/trace_preload.c");
    let android_config_source = manifest_dir.join("preload/android_config.c");
    let android_inject_source = manifest_dir.join("preload/android_inject.c");
    let hook_backend_source = manifest_dir.join("preload/hook_backend.c");
    let writer_source = manifest_dir.join("preload/trace_writer.c");
    let preload_output_dir = env_path("TRACE_PRELOAD_OUTPUT_DIR").unwrap_or(out_dir);
    fs::create_dir_all(&preload_output_dir).expect("failed to create trace preload output dir");
    let output = match target_os.as_str() {
        "macos" => preload_output_dir.join("libtrace_qbdi.dylib"),
        "linux" | "android" => preload_output_dir.join("libtrace_qbdi.so"),
        other => panic!("trace preload is not supported on target OS: {other}"),
    };
    let qbdi_generated_include = lib_dir.join("include");
    let qbdi_shared_include = lib_dir.join("include-shared");
    let preload_include = manifest_dir.join("../QBDI/tools/QBDIPreload/include");
    let preload_lib = lib_dir.join("tools/QBDIPreload/libQBDIPreload.a");

    if target_os != "android" && !preload_lib.exists() {
        panic!(
            "QBDIPreload static library does not exist: {}; build QBDI first",
            preload_lib.display()
        );
    }

    let cc = env::var_os("CC").unwrap_or_else(|| "cc".into());
    let mut command = Command::new(cc);
    match target_os.as_str() {
        "macos" => {
            command.arg("-dynamiclib");
        }
        "linux" => {
            command.arg("-shared").arg("-fPIC");
        }
        "android" => {
            command.arg("-shared").arg("-fPIC");
        }
        _ => unreachable!(),
    }

    command
        .arg("-o")
        .arg(&output)
        .arg(&source)
        .arg(&android_config_source)
        .arg(&android_inject_source)
        .arg(&hook_backend_source)
        .arg(&writer_source)
        .arg("-I")
        .arg(manifest_dir.join("preload"))
        .arg("-I")
        .arg(&qbdi_generated_include)
        .arg("-I")
        .arg(include_dir);

    if target_os != "android" {
        command.arg("-I").arg(&preload_include);
    }

    if qbdi_shared_include.exists() {
        command.arg("-I").arg(&qbdi_shared_include);
    }

    if target_os != "android" {
        command.arg(&preload_lib);
    }

    command.arg("-L").arg(lib_dir).arg("-lQBDI");

    if target_os != "android" {
        command.arg(format!("-Wl,-rpath,{}", lib_dir.display()));
    }

    if target_os == "linux" || target_os == "android" {
        command.arg("-ldl").arg("-pthread");
    }

    if env_flag("TRACE_AGENT_ENABLE_DOBBY") {
        let dobby_include_dir = env_path("DOBBY_INCLUDE_DIR")
            .expect("DOBBY_INCLUDE_DIR is required when Dobby is enabled");
        let dobby_lib_dir =
            env_path("DOBBY_LIB_DIR").expect("DOBBY_LIB_DIR is required when Dobby is enabled");
        command
            .arg("-DTRACE_AGENT_ENABLE_DOBBY=1")
            .arg("-I")
            .arg(dobby_include_dir)
            .arg("-L")
            .arg(dobby_lib_dir)
            .arg("-ldobby");
    }

    let status = command
        .status()
        .expect("failed to invoke cc for QBDI preload tracer");

    if !status.success() {
        panic!("failed to build QBDI preload tracer");
    }

    output
}

fn target_os() -> String {
    env::var("CARGO_CFG_TARGET_OS").expect("CARGO_CFG_TARGET_OS is set")
}

fn write_embedded_assets(manifest_dir: &Path, preload_dylib: &Path) -> PathBuf {
    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR is set"));
    let assets_file = out_dir.join("embedded_assets.rs");
    let mut file = fs::File::create(&assets_file).expect("failed to create embedded assets file");
    let target_os = target_os();

    let preload_name = match target_os.as_str() {
        "macos" => "libtrace_qbdi.dylib",
        "linux" | "android" => "libtrace_qbdi.so",
        other => panic!("trace preload is not supported on target OS: {other}"),
    };
    writeln!(
        file,
        "const HOST_PRELOAD_ASSET: EmbeddedAsset = EmbeddedAsset {{ name: {preload_name:?}, bytes: include_bytes!({:?}) }};",
        preload_dylib.display().to_string()
    )
    .expect("failed to write host preload asset");

    let android_staging = manifest_dir.join("target/android/staging-dobby");
    let android_assets = [
        ("libtrace_qbdi.so", android_staging.join("libtrace_qbdi.so")),
        ("libQBDI.so", android_staging.join("libQBDI.so")),
        ("libc++_shared.so", android_staging.join("libc++_shared.so")),
        (
            "trace-agent-inject",
            android_staging.join("trace-agent-inject"),
        ),
    ];
    if android_assets.iter().all(|(_, path)| path.exists()) {
        writeln!(file, "const ANDROID_STAGING_ASSETS: &[EmbeddedAsset] = &[").unwrap();
        for (name, path) in android_assets {
            println!("cargo:rerun-if-changed={}", path.display());
            writeln!(
                file,
                "    EmbeddedAsset {{ name: {name:?}, bytes: include_bytes!({:?}) }},",
                path.display().to_string()
            )
            .expect("failed to write Android staging asset");
        }
        writeln!(file, "];").unwrap();
    } else {
        writeln!(
            file,
            "const ANDROID_STAGING_ASSETS: &[EmbeddedAsset] = &[];"
        )
        .unwrap();
        println!(
            "cargo:warning=Android staging assets not embedded; build trace-agent/target/android/staging-dobby first for self-contained android-inject"
        );
    }

    assets_file
}

fn env_flag(name: &str) -> bool {
    matches!(
        env::var(name).as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES")
    )
}
