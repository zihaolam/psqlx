//! Tunnel management: SSH forwards, and AWS Session Manager forwards.
//!
//! psqlx shells out to the system `ssh` rather than embedding an SSH client.
//! That is deliberate: `~/.ssh/config` aliases, `ProxyJump`, hardware keys,
//! agent forwarding and passphrase-protected keys all keep working exactly as
//! they already do, with nothing re-implemented. The SSM path (see `ssm.rs`)
//! shells out to `aws ssm start-session` for the same reason.
//!
//! Two lifetimes, chosen per connection by `reuse`:
//!
//! - **Shared** (the default, 120s idle): a detached keeper owns the forward
//!   and later invocations borrow it, until nothing has used it for the idle
//!   timeout. See `lease.rs` for the locking that makes borrowing and expiring
//!   safe against each other.
//! - **`reuse = "off"`**: the forward belongs to one invocation and is killed
//!   on the way out. Nothing survives the process — no port, no socket, no
//!   authenticated channel.
//!
//! Sharing is emphatically *not* a revival of the multiplexed `ControlMaster`
//! an earlier version had. A master is a standing, *already authenticated* SSH
//! channel, and any process running as the same user can borrow it with
//! `ssh -S <control socket> -O forward` to tunnel anywhere the SSH host can
//! reach — without ever touching your key. A keeper publishes one forward to
//! one database address and psqlx never passes `ControlMaster`/`ControlPath`;
//! there is a test asserting that.
//!
//! The local end of an *SSH* forward is a Unix domain socket under
//! `~/.psqlx/run/`, not a TCP port, so `psql -h 127.0.0.1 -p ...` has nothing to
//! find, a port scan turns up nothing, and the 0700 directory keeps it to your
//! own uid. Session Manager can only bind a loopback TCP port — see `ssm.rs`.
//!
//! What this still does *not* do: create a boundary against a determined process
//! running as the same user. It can read `~/.ssh/` and open its own forward. The
//! answer there is a read-only database role — see the README.

use crate::config::{Connection, ForwardKind, SshConfig, SsmConfig, Transport, run_dir};
use crate::lease;
use crate::ssm;
use anyhow::{Context, Result, anyhow, bail};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, TcpListener, TcpStream};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// macOS caps `sockaddr_un.sun_path` at 104 bytes. Leave headroom.
const MAX_SOCKET_PATH: usize = 100;

/// An SSM session is an API call plus a WebSocket handshake, so it is slower to
/// come up than an SSH forward on a nearby host.
const SSM_READY_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone)]
pub enum Endpoint {
    /// No tunnel; connect straight to the configured host/port.
    Direct { host: String, port: u16 },
    /// Unix socket forward. `dir` holds `.s.PGSQL.<port>`.
    UnixSocket { dir: PathBuf, port: u16 },
    /// Loopback TCP forward.
    Tcp { port: u16 },
}

impl Endpoint {
    pub fn describe(&self) -> String {
        match self {
            Endpoint::Direct { host, port } => format!("{host}:{port}"),
            Endpoint::UnixSocket { dir, .. } => format!("unix:{}", dir.display()),
            Endpoint::Tcp { port } => format!("127.0.0.1:{port}"),
        }
    }
}

/// A tunnel this process is responsible for, or one it has borrowed.
///
/// Dropping an owned tunnel kills the child and removes the socket. Dropping a
/// borrowed one releases the in-use lock and leaves the tunnel alone — the
/// keeper that owns it decides when it goes.
pub struct Tunnel {
    pub endpoint: Endpoint,
    child: Option<Child>,
    /// Kill the child's whole process group rather than just the child.
    ///
    /// `aws ssm start-session` runs `session-manager-plugin` as a *separate*
    /// process, and the plugin is the one holding the local port and the
    /// authenticated session. Killing only `aws` would orphan it — a standing
    /// forward, exactly what this design refuses to leave behind. So the SSM
    /// child is spawned into its own process group and the group is signalled.
    group: bool,
    socket: Option<PathBuf>,
    /// Held for the lifetime of a *borrowed* tunnel: it is what stops the
    /// keeper expiring the tunnel out from under a query in flight. Never read
    /// — releasing it on drop is the whole job.
    _in_use: Option<lease::Lock>,
}

impl Tunnel {
    /// The process group of the tunnel child, for a keeper to record.
    fn child_pgid(&self) -> i32 {
        match (&self.child, self.group) {
            (Some(c), true) => c.id() as i32,
            _ => 0,
        }
    }

    /// Has the tunnel process died under us?
    fn child_exited(&mut self) -> bool {
        match &mut self.child {
            Some(c) => matches!(c.try_wait(), Ok(Some(_))),
            None => false,
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            if self.group {
                terminate_group(&mut child);
            } else {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
        if let Some(sock) = &self.socket {
            let _ = fs::remove_file(sock);
        }
    }
}

/// Open a forward to this connection's database, if it needs one.
///
/// With `reuse` set on the connection this borrows a shared tunnel, starting a
/// keeper for it if there is not one already. Otherwise the forward belongs to
/// this process and dies with it.
///
/// `interactive` allows ssh to prompt — for a key passphrase or to accept a host
/// key. Agent-driven calls pass false so a query fails fast instead of hanging
/// on a prompt nobody will answer. On the SSM path there is nothing to prompt
/// for, and it only decides whether progress is echoed.
pub fn open(name: &str, conn: &Connection, interactive: bool) -> Result<Tunnel> {
    if matches!(conn.transport()?, Transport::Direct) {
        return open_ephemeral(name, conn, interactive);
    }
    match conn.reuse_timeout()? {
        Some(_) => open_shared(name, conn, interactive),
        None => open_ephemeral(name, conn, interactive),
    }
}

/// Open a forward that belongs to this process and dies with it, ignoring any
/// `reuse` setting. This is what a keeper runs, and what `psqlx tunnel test`
/// uses so that a diagnostic leaves nothing behind.
pub fn open_ephemeral(name: &str, conn: &Connection, interactive: bool) -> Result<Tunnel> {
    open_owned(name, conn, interactive, false)
}

fn open_owned(
    name: &str,
    conn: &Connection,
    interactive: bool,
    grouped: bool,
) -> Result<Tunnel> {
    match conn.transport()? {
        Transport::Direct => Ok(Tunnel {
            endpoint: Endpoint::Direct {
                host: conn.host.clone(),
                port: conn.port,
            },
            child: None,
            group: false,
            socket: None,
            _in_use: None,
        }),
        Transport::Ssh(ssh) => open_ssh(name, conn, ssh, interactive, grouped),
        Transport::Ssm(cfg) => open_ssm(conn, cfg, interactive),
    }
}

fn open_ssh(
    name: &str,
    conn: &Connection,
    ssh: &SshConfig,
    interactive: bool,
    grouped: bool,
) -> Result<Tunnel> {
    require_ssh()?;
    let target = ssh.target();

    // Group every non-interactive forward, not just a keeper's: killing the
    // `ssh` process alone leaves anything it started still holding the
    // forward's file descriptors. `ssh -N` normally starts nothing, but "kill
    // the tree" is the property this module promises, so do not rely on that.
    //
    // Interactive stays ungrouped on purpose: a background process group that
    // reads a passphrase from /dev/tty is stopped with SIGTTIN, and being able
    // to answer that prompt is the whole point of `psqlx tunnel test`.
    let grouped = grouped || !interactive;

    let (spec, endpoint, socket) = match ssh.forward {
        ForwardKind::Socket => {
            let dir = socket_dir(name)?;
            let sock = dir.join(format!(".s.PGSQL.{}", conn.port));
            check_path_len(&sock)?;
            // ssh refuses to bind a socket path that already exists.
            let _ = fs::remove_file(&sock);
            let spec = format!("{}:{}:{}", sock.display(), conn.host, conn.port);
            (
                spec,
                Endpoint::UnixSocket {
                    dir,
                    port: conn.port,
                },
                Some(sock),
            )
        }
        ForwardKind::Tcp => {
            let local = free_port()?;
            let spec = format!("127.0.0.1:{local}:{}:{}", conn.host, conn.port);
            (spec, Endpoint::Tcp { port: local }, None)
        }
    };

    let mut child = spawn(name, ssh, &target, &spec, interactive, grouped)?;

    if let Err(e) = wait_ready(&endpoint, &mut child) {
        let _ = child.kill();
        let detail = drain_stderr(&mut child);
        let _ = child.wait();
        if let Some(sock) = &socket {
            let _ = fs::remove_file(sock);
        }
        return Err(e.context(format!(
            "ssh tunnel to {target} failed{}{}\n\n\
             The database address is taken as seen *from* {target} — currently {}:{}.\n\
             Try `ssh {target}` by hand. If the key needs a passphrase or the host key has not \
             been accepted yet, run `psqlx tunnel test {name}` once interactively.",
            if detail.is_empty() { "" } else { ":\n" },
            detail,
            conn.host,
            conn.port
        )));
    }

    Ok(Tunnel {
        endpoint,
        child: Some(child),
        group: grouped,
        socket,
        _in_use: None,
    })
}

/// Open an `aws ssm start-session` port forward.
///
/// The local end is always a loopback TCP port — Session Manager has no
/// Unix-socket equivalent — so a random free one is used per invocation.
fn open_ssm(conn: &Connection, cfg: &SsmConfig, interactive: bool) -> Result<Tunnel> {
    ssm::require_tools()?;
    let mut instance = ssm::resolve(cfg)?;

    // A cached name → id mapping can outlive the instance it names (redeploy,
    // autoscaling). One retry with a fresh lookup, then the error stands.
    for attempt in 0..2 {
        let local = free_port()?;
        let endpoint = Endpoint::Tcp { port: local };
        let mut cmd = ssm::session_command(cfg, &instance.id, &conn.host, conn.port, local);
        let mut child = spawn_grouped(&mut cmd)?;
        let watch = Watch::attach(&mut child, interactive);

        match wait_ready_ssm(&endpoint, &mut child, &watch) {
            Ok(()) => {
                return Ok(Tunnel {
                    endpoint,
                    child: Some(child),
                    group: true,
                    socket: None,
                    _in_use: None,
                });
            }
            Err(e) => {
                terminate_group(&mut child);
                let detail = watch.text();
                if attempt == 0 && instance.cached && ssm::looks_stale(&detail) {
                    ssm::forget(cfg);
                    instance = ssm::resolve(cfg)?;
                    continue;
                }
                // Name the id as well as the target, unless they are the same
                // string — the resolution step is where a wrong instance hides.
                let which = if instance.id == cfg.target.trim() {
                    String::new()
                } else {
                    format!(" ({})", instance.id)
                };
                let mut msg = format!("SSM session to {}{which} failed: {e}", cfg.target);
                if !detail.is_empty() {
                    msg.push('\n');
                    msg.push_str(&detail);
                }
                if let Some(h) = ssm::hint(cfg, &detail) {
                    msg.push_str(&format!("\n\n{h}"));
                }
                msg.push_str(&format!(
                    "\n\nThe database address is taken as seen *from* the instance — currently \
                     {}:{}.",
                    conn.host, conn.port
                ));
                return Err(anyhow!(msg));
            }
        }
    }
    unreachable!("the loop returns or errors on both attempts")
}

// ---------------------------------------------------------------------------
// Shared tunnels (opt-in, `reuse = "120s"`)
// ---------------------------------------------------------------------------

/// How long to wait for a freshly started keeper to publish its endpoint. Has
/// to cover the slowest thing underneath: an SSM name lookup plus a session.
const KEEPER_START_TIMEOUT: Duration = Duration::from_secs(60);
/// How often the keeper checks whether it is still wanted.
const KEEPER_TICK: Duration = Duration::from_secs(1);

/// Borrow this connection's shared tunnel, starting a keeper if there is none.
fn open_shared(name: &str, conn: &Connection, interactive: bool) -> Result<Tunnel> {
    for attempt in 0..2 {
        // Take the in-use lock *before* reading the lease. A keeper only
        // expires a tunnel while holding that lock exclusively, so a lease read
        // from inside it cannot be torn down underneath us.
        let in_use = lease::hold_in_use(name)?;
        match lease::read(name) {
            Some(l) => match lease::check(&l, conn) {
                Ok(()) => {
                    lease::touch(name)?;
                    return Ok(borrowed(&l, in_use));
                }
                Err(lease::Reject::KeeperDead) | Err(lease::Reject::Unreachable) => {
                    drop(in_use);
                    lease::reap_stale(name, &l);
                }
                Err(lease::Reject::Changed) => {
                    // The connection was edited since. That tunnel points at
                    // the old address, so it is not ours to borrow.
                    drop(in_use);
                    lease::kill(&l);
                    lease::remove(name);
                }
            },
            None => drop(in_use),
        }
        if attempt == 0 {
            start_keeper(name, conn, interactive)?;
        }
    }
    bail!(
        "could not borrow a shared tunnel for '{name}': its keeper went away twice in a row.\n\
         Look at {}, or turn sharing off with `psqlx conn edit {name} --reuse off`.",
        lease::log_path(name)?.display()
    );
}

fn borrowed(l: &lease::Lease, in_use: lease::Lock) -> Tunnel {
    Tunnel {
        endpoint: endpoint_from(&l.endpoint),
        child: None,
        group: false,
        // Not ours to delete: the keeper's `ssh` owns this socket.
        socket: None,
        _in_use: Some(in_use),
    }
}

fn endpoint_from(e: &lease::LeaseEndpoint) -> Endpoint {
    match e {
        lease::LeaseEndpoint::Tcp { port } => Endpoint::Tcp { port: *port },
        lease::LeaseEndpoint::Socket { dir, port } => Endpoint::UnixSocket {
            dir: PathBuf::from(dir),
            port: *port,
        },
    }
}

fn endpoint_to(e: &Endpoint) -> Result<lease::LeaseEndpoint> {
    match e {
        Endpoint::Tcp { port } => Ok(lease::LeaseEndpoint::Tcp { port: *port }),
        Endpoint::UnixSocket { dir, port } => Ok(lease::LeaseEndpoint::Socket {
            dir: dir.to_string_lossy().into_owned(),
            port: *port,
        }),
        Endpoint::Direct { .. } => bail!("a direct connection has no tunnel to share"),
    }
}

/// Start the detached keeper: `psqlx tunnel keep <name>` in its own session, so
/// it outlives this process and its terminal. Returns once the keeper has
/// published a usable endpoint.
fn start_keeper(name: &str, conn: &Connection, interactive: bool) -> Result<()> {
    // One keeper per connection, even if several queries start at the same time.
    let _serialise = lease::hold_start_lock(name)?;
    if let Some(l) = lease::read(name) {
        if lease::check(&l, conn).is_ok() {
            return Ok(()); // another invocation won the race; use its keeper
        }
    }

    let exe = std::env::current_exe().context("finding the psqlx binary to run a tunnel keeper")?;
    let log = lease::log_path(name)?;
    let out = fs::File::create(&log).with_context(|| format!("creating {}", log.display()))?;
    let _ = out.set_permissions(fs::Permissions::from_mode(0o600));

    let mut cmd = Command::new(exe);
    cmd.arg("tunnel")
        .arg("keep")
        .arg(name)
        .stdin(Stdio::null())
        .stdout(out.try_clone().context("duplicating the keeper log handle")?)
        .stderr(out);
    // A new session: no controlling terminal, its own process group. Ctrl-C in
    // the shell that happened to start it must not take the tunnel down.
    // Safety: `setsid` is async-signal-safe.
    unsafe {
        use std::os::unix::process::CommandExt;
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().context("starting the tunnel keeper")?;

    let deadline = Instant::now() + KEEPER_START_TIMEOUT;
    loop {
        if let Some(l) = lease::read(name) {
            if lease::check(&l, conn).is_ok() {
                return Ok(());
            }
        }
        // The keeper prints the underlying ssh/aws failure to its log and exits,
        // so there is no need to wait out the timeout.
        if let Ok(Some(_)) = child.try_wait() {
            bail!("{}", keeper_failure(name, conn, interactive));
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            bail!(
                "the shared tunnel for '{name}' did not come up within {}s.\n{}",
                KEEPER_START_TIMEOUT.as_secs(),
                keeper_failure(name, conn, interactive)
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Whatever the keeper managed to say, plus what to do about it.
fn keeper_failure(name: &str, conn: &Connection, interactive: bool) -> String {
    let log = lease::log_path(name).ok();
    let detail = log
        .as_ref()
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|t| t.trim().to_string())
        .unwrap_or_default();

    let mut msg = format!("the shared tunnel for '{name}' failed to start");
    if !detail.is_empty() {
        // The tail is where the failure is, and a long ssh -v log would bury it.
        let tail: Vec<&str> = detail.lines().rev().take(20).collect();
        msg.push_str(":\n");
        msg.push_str(
            &tail
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
    if let Some(cfg) = &conn.ssm {
        if let Some(h) = ssm::hint(cfg, &detail) {
            msg.push_str(&format!("\n\n{h}"));
        }
    }
    if conn.ssh.is_some() && !interactive {
        msg.push_str(&format!(
            "\n\nA keeper runs detached and cannot answer a prompt. If this host needs a \
             passphrase or its key accepted, run `psqlx tunnel test {name}` once from a terminal."
        ));
    }
    if let Some(p) = log {
        msg.push_str(&format!("\n\nFull log: {}", p.display()));
    }
    msg
}

/// Signalled by SIGTERM/SIGINT/SIGHUP. A keeper that is told to go must tear
/// its tunnel down rather than die and orphan it.
static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop_signal(_sig: libc::c_int) {
    // Async-signal-safe: one atomic store, nothing else.
    STOP.store(true, Ordering::SeqCst);
}

fn install_stop_handlers() {
    for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGHUP] {
        unsafe { libc::signal(sig, on_stop_signal as *const () as libc::sighandler_t) };
    }
}

/// The keeper itself: own one tunnel, publish it, expire it when idle.
///
/// This runs as its own detached process (`psqlx tunnel keep <name>`), one per
/// shared connection. It is not a service: nothing installs it, nothing
/// restarts it, and it exits on its own the moment the tunnel stops being used.
pub fn keep(name: &str, conn: &Connection) -> Result<()> {
    let idle = conn.reuse_timeout()?.ok_or_else(|| {
        anyhow!("'{name}' has `reuse = \"off\"`, so it has no shared tunnel to keep")
    })?;
    if lease::kind(conn) == "direct" {
        bail!("'{name}' has no tunnel to keep — it connects directly");
    }
    install_stop_handlers();

    // Detached: never interactive. Grouped: so this tunnel can be reaped by
    // pgid even if the keeper is SIGKILLed and runs no cleanup.
    let mut tun = open_owned(name, conn, false, true)?;
    let me = std::process::id() as i32;
    let published = lease::Lease {
        keeper_pid: me,
        child_pgid: tun.child_pgid(),
        kind: lease::kind(conn).to_string(),
        fingerprint: lease::fingerprint(conn),
        endpoint: endpoint_to(&tun.endpoint)?,
        idle_timeout_secs: idle.as_secs(),
        started_at: lease::unix_now(),
    };
    // Start the clock before publishing, so the tunnel cannot look ancient the
    // instant it becomes visible.
    lease::touch(name)?;
    lease::write(name, &published)?;
    eprintln!(
        "keeper up: {} at {}, idle timeout {}s",
        name,
        tun.endpoint.describe(),
        idle.as_secs()
    );

    // Held from the moment we decide to expire until the tunnel is actually
    // gone. Without that overlap a borrower could take the endpoint while it is
    // being torn down — or, on the socket forward, a *new* keeper could bind
    // the same path and have this one delete it.
    let mut expiring: Option<lease::Lock> = None;
    let reason = loop {
        std::thread::sleep(KEEPER_TICK);

        if STOP.load(Ordering::SeqCst) {
            break "asked to stop";
        }
        if tun.child_exited() {
            break "the tunnel process exited";
        }
        match lease::read(name) {
            Some(cur) if cur.keeper_pid == me => {}
            _ => break "the lease was removed or taken over",
        }
        match lease::claim_idle(name)? {
            // Somebody is holding it. Reset the clock so the countdown starts
            // when the last query finishes, not when the first one started.
            None => lease::touch(name)?,
            Some(hold) => {
                if lease::idle_for(name) >= idle {
                    lease::remove(name);
                    expiring = Some(hold);
                    break "idle";
                }
            }
        }
    };

    lease::remove(name);
    // Best effort on the non-idle paths: the exclusive lock may be unavailable
    // precisely because a borrower is mid-query, and there is nothing useful to
    // do about that except go down anyway.
    if expiring.is_none() {
        expiring = lease::claim_idle(name).ok().flatten();
    }
    eprintln!("keeper down: {name} ({reason})");
    drop(tun);
    drop(expiring);
    Ok(())
}

/// Take down a connection's shared tunnel now. False if there was none.
pub fn close(name: &str) -> Result<bool> {
    let Some(l) = lease::read(name) else {
        return Ok(false);
    };
    lease::kill(&l);
    lease::remove(name);
    Ok(true)
}

pub struct Status {
    pub name: String,
    pub kind: String,
    pub endpoint: String,
    pub keeper_pid: i32,
    pub live: bool,
    pub idle: Duration,
    pub idle_timeout: Duration,
    pub age: Duration,
}

/// Every shared tunnel with a lease on disk. Includes stale ones — a lease
/// whose keeper is gone is exactly what you want to see in a status listing.
pub fn status() -> Result<Vec<Status>> {
    let mut out = Vec::new();
    for name in lease::names()? {
        let Some(l) = lease::read(&name) else { continue };
        out.push(Status {
            endpoint: endpoint_from(&l.endpoint).describe(),
            kind: l.kind.clone(),
            keeper_pid: l.keeper_pid,
            live: lease::alive(l.keeper_pid),
            idle: lease::idle_for(&name),
            idle_timeout: Duration::from_secs(l.idle_timeout_secs),
            age: Duration::from_secs(lease::unix_now().saturating_sub(l.started_at)),
            name,
        });
    }
    Ok(out)
}

/// Spawn our own `ssh -N -L ...`. It is a child of this process and dies with it.
///
/// `grouped` puts it in its own process group, which a keeper wants so its
/// tunnel can be reaped by pgid even if the keeper itself is SIGKILLed. It is
/// off for an interactive open: a process group with no controlling terminal
/// gets SIGTTIN if `ssh` tries to read a passphrase from `/dev/tty`.
fn spawn(
    name: &str,
    ssh: &SshConfig,
    target: &str,
    spec: &str,
    interactive: bool,
    grouped: bool,
) -> Result<Child> {
    let mut cmd = Command::new("ssh");
    cmd.args(ssh_args(ssh, target, spec, interactive));

    cmd.stdin(Stdio::null()).stdout(Stdio::null());
    if interactive {
        cmd.stderr(Stdio::inherit());
    } else {
        cmd.stderr(Stdio::piped());
    }
    if grouped {
        own_process_group(&mut cmd);
    }

    cmd.spawn().with_context(|| {
        format!("failed to run `ssh` for connection '{name}' — is OpenSSH on PATH?")
    })
}

/// The argument list for one forward.
///
/// Split out from spawning so a test can assert what psqlx does and does not
/// ask ssh for — specifically that no `ControlMaster`/`ControlPath` ever
/// appears, whether or not the tunnel is shared. Sharing means one keeper
/// holding one forward; it must never mean an authenticated control socket that
/// any local process can ask for new forwards on.
fn ssh_args(ssh: &SshConfig, target: &str, spec: &str, interactive: bool) -> Vec<String> {
    let mut args: Vec<String> = vec![
        "-N".into(), // no remote command
        "-T".into(), // no tty
        "-o".into(),
        "ExitOnForwardFailure=yes".into(),
        "-o".into(),
        "ServerAliveInterval=30".into(),
        "-o".into(),
        "ServerAliveCountMax=3".into(),
        "-o".into(),
        "ConnectTimeout=15".into(),
    ];
    if !interactive {
        // Never hang an agent's query on a passphrase or host-key prompt.
        args.push("-o".into());
        args.push("BatchMode=yes".into());
    }
    if let Some(port) = ssh.port {
        args.push("-p".into());
        args.push(port.to_string());
    }
    if let Some(id) = &ssh.identity_file {
        args.push("-i".into());
        args.push(expand_tilde(id));
    }
    for opt in &ssh.options {
        args.push("-o".into());
        args.push(opt.clone());
    }
    args.push("-L".into());
    args.push(spec.to_string());
    args.push(target.to_string());
    args
}

/// Wait for the forward to accept connections, failing fast if ssh dies.
fn wait_ready(endpoint: &Endpoint, child: &mut Child) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        // If ssh already exited (bad key, refused host key, unreachable host),
        // say so now instead of waiting out the timeout.
        if let Ok(Some(status)) = child.try_wait() {
            bail!("ssh exited before the forward was ready ({status})");
        }
        let ready = match endpoint {
            Endpoint::Direct { .. } => true,
            Endpoint::Tcp { port } => TcpStream::connect_timeout(
                &SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port)),
                Duration::from_millis(500),
            )
            .is_ok(),
            Endpoint::UnixSocket { dir, port } => dir.join(format!(".s.PGSQL.{port}")).exists(),
        };
        if ready {
            return Ok(());
        }
        if Instant::now() > deadline {
            bail!(
                "the SSH forward did not come up within 15s (endpoint {})",
                endpoint.describe()
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Whatever ssh managed to say before dying, for the error message.
fn drain_stderr(child: &mut Child) -> String {
    let Some(mut err) = child.stderr.take() else {
        return String::new();
    };
    let mut buf = String::new();
    let _ = err.read_to_string(&mut buf);
    buf.trim().to_string()
}

// ---------------------------------------------------------------------------
// SSM: process group, output watching, readiness
// ---------------------------------------------------------------------------

/// Put the child in a fresh process group, so its whole tree can be signalled
/// at once.
fn own_process_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    // Safety: `setpgid` is async-signal-safe, which is the requirement for
    // anything run between fork and exec.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn spawn_grouped(cmd: &mut Command) -> Result<Child> {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    own_process_group(cmd);
    cmd.spawn()
        .context("failed to run `aws ssm start-session` — is the AWS CLI on PATH?")
}

/// SIGTERM the group, give it a moment to close the session cleanly, then
/// SIGKILL. The grace period matters: on SIGTERM the plugin calls
/// `TerminateSession`, so the session ends now rather than when AWS times it
/// out. It is capped tightly because this runs on the way out of every query.
fn terminate_group(child: &mut Child) {
    let pgid = child.id() as i32;
    unsafe { libc::killpg(pgid, libc::SIGTERM) };
    let deadline = Instant::now() + Duration::from_millis(500);
    while Instant::now() < deadline {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    unsafe { libc::killpg(pgid, libc::SIGKILL) };
    let _ = child.wait();
}

/// Reads a child's stdout and stderr in the background: notices the line that
/// says the port is open, and keeps whatever was said for the error message.
///
/// Draining is not optional. A child whose piped output nobody reads blocks
/// once the pipe buffer fills, and a session that lives for a long query would
/// eventually hit that.
struct Watch {
    text: Arc<Mutex<String>>,
    ready: Arc<AtomicBool>,
}

impl Watch {
    fn attach(child: &mut Child, echo: bool) -> Watch {
        let w = Watch {
            text: Arc::new(Mutex::new(String::new())),
            ready: Arc::new(AtomicBool::new(false)),
        };
        if let Some(out) = child.stdout.take() {
            w.spawn_reader(out, echo);
        }
        // stderr is never echoed: it ends up in the error message either way,
        // and echoing it too would print every AWS failure twice.
        if let Some(err) = child.stderr.take() {
            w.spawn_reader(err, false);
        }
        w
    }

    fn spawn_reader<R: Read + Send + 'static>(&self, stream: R, echo: bool) {
        let text = Arc::clone(&self.text);
        let ready = Arc::clone(&self.ready);
        std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(std::result::Result::ok) {
                if ssm::is_ready_line(&line) {
                    ready.store(true, Ordering::SeqCst);
                }
                if echo && !line.trim().is_empty() {
                    eprintln!("  {}", line.trim());
                }
                if let Ok(mut buf) = text.lock() {
                    // Keep the first few KB: the useful part of an AWS error is
                    // at the start, and this is going into an error message.
                    if buf.len() < 4096 {
                        buf.push_str(line.trim_end());
                        buf.push('\n');
                    }
                }
            }
        });
    }

    fn is_ready(&self) -> bool {
        self.ready.load(Ordering::SeqCst)
    }

    fn text(&self) -> String {
        self.text
            .lock()
            .map(|t| t.trim().to_string())
            .unwrap_or_default()
    }
}

/// Wait for the SSM forward, failing fast if `aws` dies.
///
/// Readiness comes from the plugin saying so, rather than from connecting to the
/// port: a probe connection that is opened and dropped is a real connection to
/// the session, and older plugin/agent pairs that do not multiplex close the
/// whole session when it goes away. The TCP check stays as a fallback for a
/// plugin whose wording we do not recognise, by which time any such plugin has
/// long since printed *something*.
fn wait_ready_ssm(endpoint: &Endpoint, child: &mut Child, watch: &Watch) -> Result<()> {
    let started = Instant::now();
    let deadline = started + SSM_READY_TIMEOUT;
    let fallback_after = Duration::from_secs(5);
    loop {
        if watch.is_ready() {
            return Ok(());
        }
        if let Ok(Some(status)) = child.try_wait() {
            bail!("`aws ssm start-session` exited before the forward was ready ({status})");
        }
        if started.elapsed() > fallback_after {
            if let Endpoint::Tcp { port } = endpoint {
                if TcpStream::connect_timeout(
                    &SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port)),
                    Duration::from_millis(200),
                )
                .is_ok()
                {
                    return Ok(());
                }
            }
        }
        if Instant::now() > deadline {
            bail!(
                "the SSM forward did not come up within {}s (endpoint {})",
                SSM_READY_TIMEOUT.as_secs(),
                endpoint.describe()
            );
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

fn socket_dir(name: &str) -> Result<PathBuf> {
    let dir = run_dir()?.join(name);
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

fn check_path_len(p: &Path) -> Result<()> {
    let len = p.as_os_str().len();
    if len > MAX_SOCKET_PATH {
        bail!(
            "the Unix socket path is {len} bytes, over the ~{MAX_SOCKET_PATH} byte limit:\n  {}\n\
             Shorten it by setting PSQLX_HOME to somewhere like ~/.psqlx, using a shorter \
             connection name, or switch this connection to a TCP forward with\n  \
             psqlx conn set-ssh <name> --forward tcp",
            p.display()
        );
    }
    Ok(())
}

fn free_port() -> Result<u16> {
    let l = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).context("finding a free local port")?;
    Ok(l.local_addr()?.port())
}

pub fn expand_tilde(p: &str) -> String {
    if let Some(rest) = p.strip_prefix("~/") {
        if let Some(home) = dirs::home_dir() {
            return home.join(rest).to_string_lossy().into_owned();
        }
    }
    p.to_string()
}

/// Is this executable on PATH? Used to say "install X" instead of letting the
/// spawn fail with a bare "No such file or directory".
pub fn on_path(bin: &str) -> bool {
    let Some(path) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path).any(|p| p.join(bin).is_file())
}

fn require_ssh() -> Result<()> {
    if on_path("ssh") {
        return Ok(());
    }
    Err(anyhow!(
        "`ssh` was not found on PATH; psqlx needs OpenSSH to open tunnels"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `aws ssm start-session` runs the plugin as a separate process, and the
    /// plugin is what holds the port and the session. If a kill can leave a
    /// grandchild running, psqlx leaves standing forwards behind — the one thing
    /// this module exists to prevent.
    #[test]
    fn terminate_group_takes_down_grandchildren() {
        let mut cmd = Command::new("sh");
        cmd.arg("-c").arg("sleep 30 & echo $!; wait");
        let mut child = spawn_grouped(&mut cmd).unwrap();

        let mut line = String::new();
        BufReader::new(child.stdout.take().unwrap())
            .read_line(&mut line)
            .unwrap();
        let grandchild: i32 = line.trim().parse().expect("pid on stdout");
        assert!(alive(grandchild), "the grandchild should be running");

        terminate_group(&mut child);

        let deadline = Instant::now() + Duration::from_secs(2);
        while alive(grandchild) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(!alive(grandchild), "grandchild {grandchild} outlived the group kill");
    }

    fn alive(pid: i32) -> bool {
        unsafe { libc::kill(pid, 0) == 0 }
    }

    /// A connection with no tunnel spawns nothing at all.
    #[test]
    fn direct_connections_have_no_child() {
        let conn: Connection = toml::from_str(
            r#"
            host = "db.example.com"
            port = 5432
            database = "app"
            user = "bot"
        "#,
        )
        .unwrap();
        let tun = open("direct", &conn, false).unwrap();
        assert!(tun.child.is_none());
        assert_eq!(tun.endpoint.describe(), "db.example.com:5432");
    }

    #[test]
    fn rejects_overlong_socket_paths() {
        let long = PathBuf::from("/".to_string() + &"x".repeat(MAX_SOCKET_PATH + 10));
        let err = check_path_len(&long).unwrap_err().to_string();
        assert!(err.contains("--forward tcp"), "got: {err}");
        assert!(check_path_len(Path::new("/tmp/short.sock")).is_ok());
    }

    #[test]
    fn target_merges_user_and_host() {
        let mut ssh = SshConfig {
            host: "bastion".into(),
            user: None,
            port: None,
            identity_file: None,
            options: vec![],
            forward: ForwardKind::default(),
        };
        assert_eq!(ssh.target(), "bastion");
        ssh.user = Some("ubuntu".into());
        assert_eq!(ssh.target(), "ubuntu@bastion");
        // An explicit user@host in `host` wins.
        ssh.host = "root@other".into();
        assert_eq!(ssh.target(), "root@other");
    }

    /// The local end must default to a Unix socket, so there is no TCP port for
    /// another process to connect to even while a query is in flight.
    #[test]
    fn forward_defaults_to_unix_socket() {
        let ssh: SshConfig = toml::from_str(r#"host = "bastion""#).unwrap();
        assert_eq!(ssh.forward, ForwardKind::Socket);
    }

    /// Sharing a tunnel must never be implemented as an SSH control socket.
    /// A keeper holds one forward to one address; a `ControlMaster` would hand
    /// any local process the ability to open new forwards anywhere the bastion
    /// can reach, without needing the key — see the module docs.
    #[test]
    fn ssh_is_never_asked_to_multiplex() {
        let ssh = SshConfig {
            host: "bastion".into(),
            user: None,
            port: Some(2222),
            identity_file: None,
            // Even an option the user supplied by hand goes through here.
            options: vec!["StrictHostKeyChecking=yes".into()],
            forward: ForwardKind::Socket,
        };
        for interactive in [true, false] {
            let args = ssh_args(&ssh, "bastion", "/tmp/s:db:5432", interactive).join(" ");
            for banned in ["ControlMaster", "ControlPath", "ControlPersist"] {
                assert!(!args.contains(banned), "ssh args contain {banned}: {args}");
            }
            assert!(args.contains("-N -T"), "{args}");
            assert!(args.ends_with("-L /tmp/s:db:5432 bastion"), "{args}");
            assert_eq!(
                args.contains("BatchMode=yes"),
                !interactive,
                "an agent's query must not be able to hang on a prompt: {args}"
            );
        }
    }

    /// There is deliberately no way to ask for a tunnel that outlives the
    /// process. If this struct ever grows a "persist"/"multiplex" knob again,
    /// the standing-endpoint hole comes back with it — see the module docs.
    #[test]
    fn ssh_config_has_no_persistence_knob() {
        let serialized = toml::to_string(&SshConfig {
            host: "bastion".into(),
            user: None,
            port: None,
            identity_file: None,
            options: vec![],
            forward: ForwardKind::Socket,
        })
        .unwrap();
        for banned in ["multiplex", "control_persist", "persistent"] {
            assert!(
                !serialized.contains(banned),
                "SshConfig grew a `{banned}` field; see the module docs for why that is unsafe"
            );
        }
    }
}
