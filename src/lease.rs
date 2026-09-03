//! Shared tunnels and their idle timer.
//!
//! With `reuse` set on a connection, the forward outlives a single `psqlx`
//! invocation: the first query that needs it starts a detached **keeper**
//! process which owns the `ssh` / `aws ssm start-session` child, and later
//! invocations borrow the endpoint it published instead of opening their own.
//! When nothing has used it for the idle timeout, the keeper tears the tunnel
//! down and exits, leaving nothing behind.
//!
//! This is opt-in, and it is a real trade — see the README. What it is *not* is
//! the multiplexed SSH `ControlMaster` that was removed: that handed any local
//! process the ability to open new forwards anywhere the bastion could reach.
//! A keeper publishes exactly one forward to one database address, and on the
//! SSH path the local end is a socket inside a 0700 directory, so only your own
//! uid can use it. On the SSM path it is necessarily a loopback TCP port, which
//! any local user can connect to for as long as it is up.
//!
//! **The locking protocol**, which is what makes "borrow" and "expire" safe
//! against each other:
//!
//! - Every borrower holds a *shared* lock on `<conn>.inuse` for as long as it
//!   holds the tunnel, and only reads the lease file *after* taking it.
//! - The keeper expires the tunnel only while holding the *exclusive* lock, and
//!   removes the lease file before releasing it.
//!
//! So a borrower that got its shared lock either sees a live lease, or sees no
//! lease at all and starts a fresh keeper. It can never adopt an endpoint that
//! is being torn down. Starting a keeper is serialised by a second lock file,
//! `<conn>.lock`, so two simultaneous first-queries produce one keeper.

use crate::config::{Connection, run_dir};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What a borrower needs in order to reach an already-open tunnel.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Lease {
    /// The keeper. Dead keeper → the lease is stale.
    pub keeper_pid: i32,
    /// Process group of the tunnel child (`ssh`, or `aws` + the SSM plugin).
    /// Recorded so a keeper that was killed with SIGKILL — which runs no
    /// cleanup — can still have its orphans reaped by whoever notices next.
    pub child_pgid: i32,
    /// "ssh" or "ssm", for `psqlx tunnel status`.
    pub kind: String,
    /// Which config this tunnel was opened for. A connection that has since
    /// been edited must not borrow a forward to the old address.
    pub fingerprint: String,
    pub endpoint: LeaseEndpoint,
    pub idle_timeout_secs: u64,
    pub started_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LeaseEndpoint {
    Tcp { port: u16 },
    Socket { dir: String, port: u16 },
}

/// Everything about a connection that changes where the tunnel points. Compared
/// as a string, so a config edit invalidates the lease instead of silently
/// borrowing a forward to the previous database.
pub fn fingerprint(conn: &Connection) -> String {
    let transport = match (&conn.ssh, &conn.ssm) {
        (Some(s), _) => format!(
            "ssh:{}|port={:?}|id={:?}|opts={:?}|fwd={}",
            s.target(),
            s.port,
            s.identity_file,
            s.options,
            s.forward.as_str()
        ),
        (None, Some(s)) => format!(
            "ssm:{}|profile={:?}|region={:?}",
            s.target.trim(),
            s.profile,
            s.region
        ),
        (None, None) => "direct".to_string(),
    };
    format!("{transport}|db={}:{}", conn.host, conn.port)
}

pub fn kind(conn: &Connection) -> &'static str {
    match (&conn.ssh, &conn.ssm) {
        (Some(_), _) => "ssh",
        (None, Some(_)) => "ssm",
        (None, None) => "direct",
    }
}

// ---------------------------------------------------------------------------
// Paths
// ---------------------------------------------------------------------------

fn path(name: &str, ext: &str) -> Result<PathBuf> {
    Ok(run_dir()?.join(format!("{name}.{ext}")))
}

pub fn lease_path(name: &str) -> Result<PathBuf> {
    path(name, "lease.json")
}
fn inuse_path(name: &str) -> Result<PathBuf> {
    path(name, "inuse")
}
fn used_path(name: &str) -> Result<PathBuf> {
    path(name, "used")
}
fn start_lock_path(name: &str) -> Result<PathBuf> {
    path(name, "lock")
}
pub fn log_path(name: &str) -> Result<PathBuf> {
    path(name, "log")
}

/// Unix seconds. Used for the lease's "started at", which is display-only.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Locks
// ---------------------------------------------------------------------------

/// A held `flock`. Released when dropped, and by the kernel if the process
/// dies — so a crashed borrower cannot pin a tunnel open forever.
pub struct Lock {
    file: File,
}

impl Drop for Lock {
    fn drop(&mut self) {
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

fn lock_file(p: &PathBuf) -> Result<File> {
    let f = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(p)
        .with_context(|| format!("opening {}", p.display()))?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    Ok(f)
}

fn take(p: &PathBuf, op: i32) -> Result<Option<Lock>> {
    let file = lock_file(p)?;
    let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
    if rc == 0 {
        return Ok(Some(Lock { file }));
    }
    let err = std::io::Error::last_os_error();
    if op & libc::LOCK_NB != 0
        && err.raw_os_error() == Some(libc::EWOULDBLOCK)
    {
        return Ok(None); // held by someone else, which is an answer not a failure
    }
    Err(err).with_context(|| format!("locking {}", p.display()))
}

/// Shared "I am using this tunnel" lock, held for as long as the caller holds
/// the tunnel handle. Blocks only against a keeper that is mid-teardown, which
/// takes milliseconds.
pub fn hold_in_use(name: &str) -> Result<Lock> {
    take(&inuse_path(name)?, libc::LOCK_SH)?.context("taking the shared in-use lock")
}

/// Is anybody using this tunnel right now? Returns the exclusive lock when
/// nobody is, so the caller can expire the tunnel while still holding it.
pub fn claim_idle(name: &str) -> Result<Option<Lock>> {
    take(&inuse_path(name)?, libc::LOCK_EX | libc::LOCK_NB)
}

/// Serialises "no lease → start a keeper" so two first-queries make one keeper.
pub fn hold_start_lock(name: &str) -> Result<Lock> {
    take(&start_lock_path(name)?, libc::LOCK_EX)?.context("taking the tunnel start lock")
}

// ---------------------------------------------------------------------------
// The idle clock
// ---------------------------------------------------------------------------

/// Mark the tunnel as used *now*. Called when a borrower picks it up, and by
/// the keeper for as long as a borrower holds it, so the countdown starts when
/// the last query finishes rather than when the first one started.
pub fn touch(name: &str) -> Result<()> {
    let p = used_path(name)?;
    fs::write(&p, []).with_context(|| format!("touching {}", p.display()))?;
    let _ = fs::set_permissions(&p, fs::Permissions::from_mode(0o600));
    Ok(())
}

/// How long since the last use. A missing marker counts as "just now" rather
/// than "forever ago": a keeper must not expire a tunnel it has just opened.
pub fn idle_for(name: &str) -> Duration {
    let Ok(p) = used_path(name) else {
        return Duration::ZERO;
    };
    let Ok(mtime) = fs::metadata(&p).and_then(|m| m.modified()) else {
        return Duration::ZERO;
    };
    SystemTime::now()
        .duration_since(mtime)
        .unwrap_or(Duration::ZERO)
}

// ---------------------------------------------------------------------------
// Read / write
// ---------------------------------------------------------------------------

pub fn read(name: &str) -> Option<Lease> {
    let p = lease_path(name).ok()?;
    let text = fs::read_to_string(p).ok()?;
    serde_json::from_str(&text).ok()
}

pub fn write(name: &str, lease: &Lease) -> Result<()> {
    let p = lease_path(name)?;
    let tmp = p.with_extension("json.tmp");
    let mut f = File::create(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(serde_json::to_string_pretty(lease)?.as_bytes())?;
    f.set_permissions(fs::Permissions::from_mode(0o600))?;
    drop(f);
    fs::rename(&tmp, &p).with_context(|| format!("installing {}", p.display()))?;
    Ok(())
}

pub fn remove(name: &str) {
    if let Ok(p) = lease_path(name) {
        let _ = fs::remove_file(p);
    }
    if let Ok(p) = used_path(name) {
        let _ = fs::remove_file(p);
    }
}

/// Every connection name with a lease file on disk, live or stale.
pub fn names() -> Result<Vec<String>> {
    let mut out = Vec::new();
    let dir = run_dir()?;
    for entry in fs::read_dir(&dir).with_context(|| format!("reading {}", dir.display()))? {
        let entry = entry?;
        let file = entry.file_name();
        let file = file.to_string_lossy();
        if let Some(name) = file.strip_suffix(".lease.json") {
            out.push(name.to_string());
        }
    }
    out.sort();
    Ok(out)
}

// ---------------------------------------------------------------------------
// Liveness
// ---------------------------------------------------------------------------

pub fn alive(pid: i32) -> bool {
    pid > 0 && unsafe { libc::kill(pid, 0) } == 0
}

/// Take down a tunnel described by a lease: the keeper first (so it runs its
/// own cleanup), then the tunnel's process group directly, in case the keeper
/// was already gone and left it orphaned.
pub fn kill(lease: &Lease) {
    if alive(lease.keeper_pid) {
        unsafe { libc::kill(lease.keeper_pid, libc::SIGTERM) };
        let deadline = std::time::Instant::now() + Duration::from_millis(1500);
        while alive(lease.keeper_pid) && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    if lease.child_pgid > 1 {
        unsafe { libc::killpg(lease.child_pgid, libc::SIGTERM) };
    }
    if alive(lease.keeper_pid) {
        unsafe { libc::kill(lease.keeper_pid, libc::SIGKILL) };
    }
}

/// Drop a lease whose keeper is gone, killing anything it left running.
pub fn reap_stale(name: &str, lease: &Lease) {
    if lease.child_pgid > 1 {
        unsafe { libc::killpg(lease.child_pgid, libc::SIGTERM) };
    }
    remove(name);
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Why a lease could not be used, for the caller to decide what to do.
#[derive(Debug, PartialEq, Eq)]
pub enum Reject {
    /// Keeper is gone; anything it left behind should be reaped.
    KeeperDead,
    /// Opened for a different config than the one we have now.
    Changed,
    /// The endpoint is not accepting connections any more.
    Unreachable,
}

pub fn check(lease: &Lease, conn: &Connection) -> Result<(), Reject> {
    if !alive(lease.keeper_pid) {
        return Err(Reject::KeeperDead);
    }
    if lease.fingerprint != fingerprint(conn) {
        return Err(Reject::Changed);
    }
    if !reachable(&lease.endpoint) {
        return Err(Reject::Unreachable);
    }
    Ok(())
}

/// Is the published endpoint still there?
///
/// A keeper whose tunnel died notices within a second and exits, but a query
/// that lands inside that window would otherwise fail with a bare "connection
/// refused". Checking here instead turns that into "start a fresh tunnel", so
/// reuse repairs itself.
fn reachable(endpoint: &LeaseEndpoint) -> bool {
    match endpoint {
        LeaseEndpoint::Socket { dir, port } => {
            PathBuf::from(dir).join(format!(".s.PGSQL.{port}")).exists()
        }
        LeaseEndpoint::Tcp { port } => std::net::TcpStream::connect_timeout(
            &std::net::SocketAddr::from(([127, 0, 0, 1], *port)),
            Duration::from_millis(250),
        )
        .is_ok(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(extra: &str) -> Connection {
        let base = r#"
            host = "127.0.0.1"
            port = 5432
            database = "app"
            user = "bot"
        "#;
        toml::from_str(&format!("{base}{extra}")).unwrap()
    }

    fn lease_for(conn: &Connection, port: u16) -> Lease {
        Lease {
            keeper_pid: std::process::id() as i32,
            child_pgid: 0,
            kind: kind(conn).to_string(),
            fingerprint: fingerprint(conn),
            endpoint: LeaseEndpoint::Tcp { port },
            idle_timeout_secs: 120,
            started_at: unix_now(),
        }
    }

    /// A listener so the endpoint check has something to find; held by the
    /// caller for the duration of the test.
    fn listening() -> (std::net::TcpListener, u16) {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        (l, port)
    }

    /// Editing the connection must invalidate the lease. Borrowing a forward
    /// opened for a different database is the one silent failure that would
    /// send a query to the wrong server.
    #[test]
    fn config_changes_invalidate_a_lease() {
        let (_listener, port) = listening();
        let a = conn("[ssm]\ntarget = \"insurance-development\"\n");
        let lease = lease_for(&a, port);
        assert_eq!(check(&lease, &a), Ok(()));

        for edited in [
            "[ssm]\ntarget = \"insurance-staging\"\n",
            "[ssm]\ntarget = \"insurance-development\"\nprofile = \"other\"\n",
            "[ssm]\ntarget = \"insurance-development\"\nregion = \"eu-west-1\"\n",
        ] {
            assert_eq!(
                check(&lease, &conn(edited)),
                Err(Reject::Changed),
                "should not borrow across: {edited}"
            );
        }

        // The database address is part of it too, not just the tunnel host.
        let moved: Connection = toml::from_str(
            "host = \"127.0.0.1\"\nport = 6432\ndatabase = \"app\"\nuser = \"bot\"\n\
             [ssm]\ntarget = \"insurance-development\"\n",
        )
        .unwrap();
        assert_eq!(check(&lease, &moved), Err(Reject::Changed));
    }

    #[test]
    fn a_dead_keeper_rejects_before_anything_else() {
        let c = conn("[ssm]\ntarget = \"insurance-development\"\n");
        let mut lease = lease_for(&c, 1);
        // pid 1 is alive but is not our keeper; use an implausible pid instead.
        lease.keeper_pid = 0x7FFF_FFFE;
        assert_eq!(check(&lease, &c), Err(Reject::KeeperDead));
    }

    #[test]
    fn ssh_and_ssm_fingerprints_never_collide() {
        let a = fingerprint(&conn("[ssh]\nhost = \"bastion\"\n"));
        let b = fingerprint(&conn("[ssm]\ntarget = \"bastion\"\n"));
        assert_ne!(a, b);
        assert!(a.starts_with("ssh:"));
        assert!(b.starts_with("ssm:"));
    }

    /// A tunnel that has just come up has no `.used` marker yet. If that read
    /// as "idle since the epoch" the keeper would expire it immediately.
    #[test]
    fn a_missing_use_marker_is_not_ancient() {
        assert_eq!(idle_for("no-such-connection-anywhere"), Duration::ZERO);
    }

    /// The shared lock must not exclude a second borrower — concurrent queries
    /// on one tunnel are the normal case.
    #[test]
    fn borrowers_do_not_block_each_other_but_do_block_expiry() {
        let name = "lease-test-locks";
        let a = hold_in_use(name).unwrap();
        let b = hold_in_use(name).unwrap();
        assert!(
            claim_idle(name).unwrap().is_none(),
            "a keeper must not be able to expire a tunnel that is in use"
        );
        drop(a);
        drop(b);
        assert!(
            claim_idle(name).unwrap().is_some(),
            "with every borrower gone the keeper must be able to claim it"
        );
        let _ = fs::remove_file(inuse_path(name).unwrap());
    }
}
