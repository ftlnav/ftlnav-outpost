use std::fs;
use std::path::Path;
use std::process::{Output, Stdio};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use tokio::io::AsyncWriteExt;
use tokio::process::{Child, Command};
use tokio::time::{Instant, sleep, timeout};

pub fn command(program: &Path, dir: Option<&Path>) -> Command {
    let mut child = Command::new(program);
    child
        .kill_on_drop(true)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if let Some(dir) = dir {
        child.current_dir(dir);
    }
    #[cfg(target_os = "linux")]
    {
        let parent = std::process::id();
        // Only async-signal-safe syscalls run after fork. Check for parent loss both before and after prctl.
        unsafe {
            child.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                if libc::getppid() as u32 != parent {
                    return Err(std::io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
    }
    child
}

pub async fn checked_output(
    mut command: Command,
    input: Option<&[u8]>,
    operation: &str,
) -> Result<Output> {
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    if input.is_some() {
        command.stdin(Stdio::piped());
    }
    let mut child = command
        .spawn()
        .with_context(|| format!("could not start {operation}"))?;
    let run = async move {
        if let Some(input) = input {
            let mut stdin = child
                .stdin
                .take()
                .context("core command input unavailable")?;
            stdin.write_all(input).await?;
        }
        child
            .wait_with_output()
            .await
            .context("collect core command result")
    };
    let output = timeout(Duration::from_secs(8), run)
        .await
        .with_context(|| format!("{operation} timed out"))??;
    // In particular, never print diagnostics of a child that reads credential-bearing configuration.
    ensure!(
        output.status.success(),
        "{operation} failed ({})",
        output.status
    );
    Ok(output)
}

pub async fn terminate(child: &mut Child) -> Result<()> {
    if child.try_wait()?.is_none() {
        child.kill().await.context("stop owned proxy core")?;
    }
    Ok(())
}

pub async fn wait_until_listening(child: &mut Child, port: u16, udp: bool) -> Result<()> {
    let pid = child.id().context("proxy core did not start")?;
    let deadline = Instant::now() + Duration::from_secs(4);
    loop {
        ensure!(
            child.try_wait()?.is_none(),
            "proxy core stopped before opening its endpoint"
        );
        if owns_socket(pid, port, udp).unwrap_or(false) {
            return Ok(());
        }
        if Instant::now() >= deadline {
            bail!("proxy core did not open its own endpoint before timeout");
        }
        sleep(Duration::from_millis(40)).await;
    }
}

fn owns_socket(pid: u32, port: u16, udp: bool) -> std::io::Result<bool> {
    let mut inodes = std::collections::BTreeSet::new();
    for entry in fs::read_dir(format!("/proc/{pid}/fd"))? {
        let entry = entry?;
        let Ok(link) = fs::read_link(entry.path()) else {
            continue;
        };
        let link = link.to_string_lossy();
        if let Some(inode) = link
            .strip_prefix("socket:[")
            .and_then(|rest| rest.strip_suffix(']'))
        {
            inodes.insert(inode.to_owned());
        }
    }
    let tables = if udp {
        ["udp", "udp6"]
    } else {
        ["tcp", "tcp6"]
    };
    for table in tables {
        let Ok(contents) = fs::read_to_string(format!("/proc/{pid}/net/{table}")) else {
            continue;
        };
        for row in contents.lines().skip(1) {
            let fields: Vec<_> = row.split_whitespace().take(10).collect();
            if fields.len() < 10 || (!udp && fields[3] != "0A") || !inodes.contains(fields[9]) {
                continue;
            }
            if fields[1]
                .rsplit_once(':')
                .and_then(|(_, raw)| u16::from_str_radix(raw, 16).ok())
                == Some(port)
            {
                return Ok(true);
            }
        }
    }
    Ok(false)
}
