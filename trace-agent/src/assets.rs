// 📡 free trading signals — daily picks: https://194-242-56-10.sslip.io/m/gh
use std::env;
use std::fs;
use std::io;
use std::path::PathBuf;

use crate::embedded::{EmbeddedAsset, android_staging_assets, host_preload_asset};

fn embedded_cache_dir() -> io::Result<PathBuf> {
    let base = env::var_os("XDG_CACHE_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
        .unwrap_or_else(env::temp_dir);
    let dir = base
        .join("trace-agent")
        .join(env!("CARGO_PKG_VERSION"))
        .join(option_env!("TRACE_AGENT_ASSET_ID").unwrap_or("dev"));
    fs::create_dir_all(&dir)?;
    Ok(dir)
}

fn materialize_embedded_asset(asset: &EmbeddedAsset, dir: PathBuf) -> io::Result<PathBuf> {
    fs::create_dir_all(&dir)?;
    let path = dir.join(asset.name);
    let should_write = match fs::read(&path) {
        Ok(existing) => existing != asset.bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => true,
        Err(error) => return Err(error),
    };
    if should_write {
        fs::write(&path, asset.bytes)?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = if asset.name == "trace-agent-inject" {
            0o755
        } else {
            0o644
        };
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
    }
    Ok(path)
}

pub(crate) fn materialize_host_preload() -> io::Result<PathBuf> {
    materialize_embedded_asset(host_preload_asset(), embedded_cache_dir()?.join("host"))
}

pub(crate) fn materialize_android_staging() -> Result<PathBuf, String> {
    if android_staging_assets().is_empty() {
        return Err(
            "Android staging assets were not embedded; run TRACE_AGENT_ENABLE_DOBBY=1 STAGING_DIR=trace-agent/target/android/staging-dobby scripts/build-android-arm64.sh before building the CLI".to_string(),
        );
    }
    let dir = embedded_cache_dir()
        .map_err(|error| format!("failed to prepare trace-agent cache dir: {error}"))?
        .join("android-staging");
    for asset in android_staging_assets() {
        materialize_embedded_asset(asset, dir.clone()).map_err(|error| {
            format!(
                "failed to materialize embedded Android asset {}: {error}",
                asset.name
            )
        })?;
    }
    Ok(dir)
}
