// 📡 Trading signals: https://194-242-56-10.sslip.io/m/gh
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, ExitCode};
use std::thread;
use std::time::Duration;

use crate::assets::{materialize_android_staging, materialize_host_preload};
use crate::cli::TraceCommand;

fn deploy_android_staging(adb: &str, local_dir: &Path, remote_dir: &str) -> Result<(), String> {
    let mkdir_status = ProcessCommand::new(adb)
        .arg("shell")
        .arg(format!("mkdir -p {}", shell_quote(remote_dir)))
        .status()
        .map_err(|error| format!("failed to create remote agent dir via adb: {error}"))?;
    if !mkdir_status.success() {
        return Err(format!(
            "failed to create remote agent dir {remote_dir}: {mkdir_status}"
        ));
    }

    let push_status = ProcessCommand::new(adb)
        .arg("push")
        .arg(format!("{}/.", local_dir.display()))
        .arg(format!("{remote_dir}/"))
        .status()
        .map_err(|error| format!("failed to push embedded Android staging via adb: {error}"))?;
    if !push_status.success() {
        return Err(format!(
            "failed to push embedded Android staging to {remote_dir}: {push_status}"
        ));
    }

    let chmod_status = ProcessCommand::new(adb)
        .arg("shell")
        .arg(format!(
            "chmod 755 {}/trace-agent-inject {}/libtrace_qbdi.so {}/libQBDI.so {}/libc++_shared.so",
            shell_quote(remote_dir),
            shell_quote(remote_dir),
            shell_quote(remote_dir),
            shell_quote(remote_dir)
        ))
        .status()
        .map_err(|error| format!("failed to chmod remote Android staging via adb: {error}"))?;
    if !chmod_status.success() {
        return Err(format!(
            "failed to chmod remote Android staging in {remote_dir}: {chmod_status}"
        ));
    }

    Ok(())
}

pub(crate) fn run_trace(command: TraceCommand) -> ExitCode {
    match command {
        TraceCommand::Run {
            target,
            out,
            snapshot_interval,
            args,
        } => run_trace_target(target, out, snapshot_interval, args),
        TraceCommand::AndroidInject {
            pid,
            process,
            remote_agent_dir,
            module,
            offset,
            out,
            config,
            status,
            run_as_package,
            status_timeout_ms,
            snapshot_interval,
            self_test,
            stage,
            adb,
        } => run_android_inject(AndroidInjectOptions {
            pid,
            process,
            remote_agent_dir,
            module,
            offset,
            out,
            config,
            status,
            run_as_package,
            status_timeout_ms,
            snapshot_interval,
            self_test,
            stage,
            adb,
        }),
    }
}

struct AndroidInjectOptions {
    pid: Option<u32>,
    process: Option<String>,
    remote_agent_dir: String,
    module: String,
    offset: String,
    out: String,
    config: String,
    status: Option<String>,
    run_as_package: Option<String>,
    status_timeout_ms: u64,
    snapshot_interval: u64,
    self_test: bool,
    stage: String,
    adb: String,
}

fn run_android_inject(options: AndroidInjectOptions) -> ExitCode {
    if options.pid.is_none() && options.process.is_none() {
        eprintln!("either --pid or --process is required");
        return ExitCode::FAILURE;
    }
    match materialize_android_staging().and_then(|local_dir| {
        deploy_android_staging(&options.adb, &local_dir, &options.remote_agent_dir)
    }) {
        Ok(()) => {}
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    }
    let injector = format!("{}/trace-agent-inject", options.remote_agent_dir);
    let agent = format!("{}/libtrace_qbdi.so", options.remote_agent_dir);
    let status_path = options
        .status
        .clone()
        .unwrap_or_else(|| format!("{}.status", options.config));

    let _ = ProcessCommand::new(&options.adb)
        .arg("shell")
        .arg(wrap_android_shell(
            &format!("rm -f {}", shell_quote(&status_path)),
            options.run_as_package.as_deref(),
        ))
        .status();

    let mut command = ProcessCommand::new(&options.adb);
    let mut remote_parts = vec![shell_quote(&injector)];
    if let Some(pid) = options.pid {
        remote_parts.push("--pid".to_string());
        remote_parts.push(pid.to_string());
    }
    if let Some(process) = options.process {
        remote_parts.push("--process".to_string());
        remote_parts.push(shell_quote(&process));
    }
    remote_parts.extend([
        "--agent".to_string(),
        shell_quote(&agent),
        "--module".to_string(),
        shell_quote(&options.module),
        "--out".to_string(),
        shell_quote(&options.out),
        "--config".to_string(),
        shell_quote(&options.config),
        "--status".to_string(),
        shell_quote(&status_path),
        "--snapshot-interval".to_string(),
        options.snapshot_interval.to_string(),
    ]);
    if options.self_test {
        remote_parts.push("--self-test".to_string());
    }
    remote_parts.push("--stage".to_string());
    remote_parts.push(shell_quote(&options.stage));

    remote_parts.push("--offset".to_string());
    remote_parts.push(shell_quote(&options.offset));
    command.arg("shell").arg(wrap_android_shell(
        &remote_parts.join(" "),
        options.run_as_package.as_deref(),
    ));

    match command.status() {
        Ok(status) if status.success() => {
            match wait_android_inject_status(
                &options.adb,
                &status_path,
                options.status_timeout_ms,
                options.run_as_package.as_deref(),
                &options.stage,
            ) {
                Ok(()) => ExitCode::SUCCESS,
                Err(error) => {
                    eprintln!("{error}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(status) => {
            eprintln!("android injector exited with status: {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("failed to run adb injector command: {error}");
            ExitCode::FAILURE
        }
    }
}

fn shell_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn wrap_android_shell(command: &str, run_as_package: Option<&str>) -> String {
    match run_as_package {
        Some(package) => format!(
            "run-as {} sh -c {}",
            shell_quote(package),
            shell_quote(command)
        ),
        None => command.to_string(),
    }
}

fn wait_android_inject_status(
    adb: &str,
    status_path: &str,
    timeout_ms: u64,
    run_as_package: Option<&str>,
    stage: &str,
) -> Result<(), String> {
    let deadline = std::time::Instant::now() + Duration::from_millis(timeout_ms);
    loop {
        let output = ProcessCommand::new(adb)
            .arg("shell")
            .arg(wrap_android_shell(
                &format!("cat {} 2>/dev/null || true", shell_quote(status_path)),
                run_as_package,
            ))
            .output()
            .map_err(|error| format!("failed to read inject status via adb: {error}"))?;
        let status = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let expected = if stage == "load" { "loaded" } else { "ok" };
        if status == expected {
            return Ok(());
        }
        if !status.is_empty() {
            return Err(format!("android inject hook failed: {status}"));
        }
        if std::time::Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for android inject status: {status_path}"
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn run_trace_target(
    target: PathBuf,
    out: Option<PathBuf>,
    snapshot_interval: u64,
    args: Vec<OsString>,
) -> ExitCode {
    if !target.exists() {
        eprintln!("target does not exist: {}", target.display());
        return ExitCode::FAILURE;
    }
    let preload_library = match materialize_host_preload() {
        Ok(path) => path,
        Err(error) => {
            eprintln!("failed to materialize embedded preload library: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut command = ProcessCommand::new(&target);
    command.args(args).env(
        "TRACE_AGENT_SNAPSHOT_INTERVAL",
        snapshot_interval.to_string(),
    );

    if cfg!(target_os = "macos") {
        command
            .env("DYLD_BIND_AT_LAUNCH", "1")
            .env("DYLD_INSERT_LIBRARIES", &preload_library);
    } else if cfg!(target_os = "linux") {
        command.env("LD_PRELOAD", &preload_library);
    } else {
        eprintln!("trace run is not supported on this platform");
        return ExitCode::FAILURE;
    }

    if let Some(out) = out {
        command.env("TRACE_AGENT_OUT", out);
    }

    let status = command.status();

    match status {
        Ok(status) if status.success() => ExitCode::SUCCESS,
        Ok(status) => {
            eprintln!("target exited with status: {status}");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("failed to run target {}: {error}", target.display());
            ExitCode::FAILURE
        }
    }
}
