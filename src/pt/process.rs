//! Starts and ends the process of a program.

use std::borrow::Borrow;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use std::{env, io};

#[cfg(unix)]
use rustix::process::{Pid, Signal, kill_process_group};
use tokio::process::{Child, ChildStdin, Command};
use tokio::time::timeout;

/// Returns the command that starts the program. It gets the environment of the client, with what
/// pt-spec says to tell it.
pub(super) fn command(path: &Path, transports: &[impl Borrow<str>], state_dir: &Path) -> io::Result<Command> {
    let mut command = Command::new(path);
    for (name, _) in env::vars_os() {
        if name.to_string_lossy().to_uppercase().starts_with("TOR_PT_") {
            command.env_remove(name);
        }
    }
    command
        .env("TOR_PT_MANAGED_TRANSPORT_VER", "1")
        .env("TOR_PT_CLIENT_TRANSPORTS", transports.join(","))
        .env("TOR_PT_STATE_LOCATION", std::path::absolute(state_dir)?)
        .env("TOR_PT_EXIT_ON_STDIN_CLOSE", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // Keeps Ctrl-C in a terminal from the program. The client gets it, and ends the program.
    #[cfg(unix)]
    command.process_group(0);
    #[cfg(target_os = "linux")]
    end_with_client(&mut command);
    // Keeps a console window from opening if the client has none.
    #[cfg(windows)]
    command.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    Ok(command)
}

/// Has Linux tell the program to end if the client is killed, even if the program does not notice
/// that its input is closed. C Tor does the same.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn end_with_client(command: &mut Command) {
    use rustix::process::{getpid, getppid, set_parent_process_death_signal};

    let client = getpid();
    let set_signal = move || {
        set_parent_process_death_signal(Some(Signal::TERM))?;
        // It is not sent if the client had ended before.
        if getppid() == Some(client) { Ok(()) } else { Err(rustix::io::Errno::SRCH.into()) }
    };
    // SAFETY: the closure runs in the new process before that becomes the program. Until then it
    // is a copy of one thread of the client, in which locks can be held forever, for example that
    // of the allocator. The closure only makes two system calls and compares two numbers.
    unsafe { command.pre_exec(set_signal) };
}

/// Tells the program to end with the first two steps of pt-spec: its input is closed, and later
/// it gets SIGTERM, which Windows does not have. It may take `limit` for each.
pub(super) async fn ask_to_end(child: &mut Child, input: Option<ChildStdin>, limit: Duration) {
    drop(input);
    if timeout(limit, child.wait()).await.is_err() {
        #[cfg(unix)]
        signal_group(child, Signal::TERM);
        let _ = timeout(limit, child.wait()).await;
    }
}

/// Ends the program if it still runs.
pub(super) async fn kill(child: &mut Child) {
    #[cfg(unix)]
    signal_group(child, Signal::KILL);
    let _ = child.kill().await;
}

/// Sends a signal to the program and to its children, for one that is started by a script.
#[cfg(unix)]
fn signal_group(child: &Child, signal: Signal) {
    // There is no ID any more if the process has ended, so this meets no other one.
    if let Some(group) = child.id().and_then(|id| Pid::from_raw(id.cast_signed())) {
        let _ = kill_process_group(group, signal);
    }
}
