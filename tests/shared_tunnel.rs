//! The keeper lifecycle, end to end, against a stub `ssh`.
//!
//! This is the part of psqlx where a mistake is a *process* left behind rather
//! than a wrong answer: a keeper that never exits, an `ssh` orphaned by a
//! keeper that died, a socket deleted out from under a live forward. None of
//! that shows up in a unit test, so this drives the real binary.
//!
//! `ssh` is shadowed on PATH by a script that does the one thing psqlx checks
//! for readiness — create the forward's socket path — and then waits to be
//! signalled. No network, no sshd, no database.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// Unix socket paths are capped near 104 bytes, and the forward's socket lives
/// under this directory — so it has to be short, not a tidy temp path.
///
/// A counter, not a timestamp: these tests run in parallel and two of them
/// starting within the same fraction of a millisecond would otherwise share a
/// home, which shows up as a baffling "connection already exists".
fn home() -> PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let dir = PathBuf::from(format!(
        "/tmp/pxt-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::SeqCst)
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// A stand-in for `ssh -N -T … -L <socket>:<host>:<port> <target>`: it creates
/// the socket path psqlx is waiting for, then sleeps until it is signalled.
fn stub_ssh(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let ssh = bin.join("ssh");
    fs::write(
        &ssh,
        r#"#!/bin/sh
# Find the -L spec and take the socket path off the front of it.
spec=""
while [ $# -gt 0 ]; do
  case "$1" in
    -L) spec="$2"; shift 2 ;;
    *) shift ;;
  esac
done
[ -n "$spec" ] || { echo "stub ssh: no -L" >&2; exit 2; }
sock=$(printf '%s' "$spec" | sed 's/:[^:]*:[^:]*$//')
mkdir -p "$(dirname "$sock")"
: > "$sock"
trap 'rm -f "$sock"; exit 0' TERM INT
# Short sleeps in a loop, not one long one: a long-lived grandchild would hold
# this process's inherited stdio open long after it is killed, and the trap
# only runs between commands anyway.
while : ; do sleep 0.2; done
"#,
    )
    .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ssh, fs::Permissions::from_mode(0o755)).unwrap();
    }
    bin
}

struct Env {
    home: PathBuf,
    bin: PathBuf,
    /// Connections this test created, so cleanup only ever kills its own
    /// keepers — these tests run in parallel in one process, and a `pgrep` for
    /// "tunnel keep" would match a sibling's.
    conns: std::cell::RefCell<Vec<String>>,
}

impl Env {
    fn new() -> Env {
        let home = home();
        let bin = stub_ssh(&home);
        Env {
            home,
            bin,
            conns: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn psqlx(&self, args: &[&str]) -> Output {
        let path = format!(
            "{}:{}",
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        Command::new(env!("CARGO_BIN_EXE_psqlx"))
            .args(args)
            .env("PSQLX_HOME", &self.home)
            .env("PATH", path)
            .output()
            .expect("running psqlx")
    }

    fn run(&self, args: &[&str]) -> String {
        let out = self.psqlx(args);
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    }

    fn lease(&self, conn: &str) -> PathBuf {
        self.home.join("run").join(format!("{conn}.lease.json"))
    }

    fn socket(&self, conn: &str, port: u16) -> PathBuf {
        self.home
            .join("run")
            .join(conn)
            .join(format!(".s.PGSQL.{port}"))
    }

    fn keepers(&self, conn: &str) -> Vec<i32> {
        pgrep(&format!("tunnel keep {conn}"))
    }

    /// Stub `ssh` processes started for *this* test's home only, so a sibling
    /// test's forward is never mistaken for a leak.
    fn stub_sshs(&self) -> Vec<i32> {
        pgrep(&format!("{}/run", self.home.display()))
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        // Never leave the test's own processes or files behind, however it ends.
        let mine: Vec<i32> = self
            .conns
            .borrow()
            .iter()
            .flat_map(|c| self.keepers(c))
            .chain(self.stub_sshs())
            .collect();
        for pid in mine {
            let _ = Command::new("kill").arg("-9").arg(pid.to_string()).output();
        }
        let _ = fs::remove_dir_all(&self.home);
    }
}

fn pgrep(pattern: &str) -> Vec<i32> {
    let out = Command::new("pgrep")
        .arg("-f")
        .arg(pattern)
        .output()
        .expect("running pgrep");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|p| p.parse().ok())
        .collect()
}

/// Poll rather than sleep-and-hope: these are process lifecycle transitions,
/// and a fixed sleep is either slow or flaky.
fn wait_until(what: &str, timeout: Duration, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("timed out waiting for: {what}");
}

fn add(env: &Env, conn: &str, port: u16, reuse: &str) {
    env.conns.borrow_mut().push(conn.to_string());
    let port = port.to_string();
    let out = env.run(&[
        "conn",
        "add",
        conn,
        "--ssh",
        "stub-bastion",
        "--host",
        "127.0.0.1",
        "--port",
        &port,
        "--db",
        "app",
        "--user",
        "bot",
        "--no-password",
        "--sslmode",
        "disable",
        "--reuse",
        reuse,
        "--no-test",
    ]);
    assert!(out.contains("Added connection"), "{out}");
}

/// Same, but says nothing about `reuse` — so it gets the built-in default.
fn add_without_reuse(env: &Env, conn: &str, port: u16) {
    env.conns.borrow_mut().push(conn.to_string());
    let port = port.to_string();
    let out = env.run(&[
        "conn", "add", conn, "--ssh", "stub-bastion", "--host", "127.0.0.1", "--port", &port,
        "--db", "app", "--user", "bot", "--no-password", "--sslmode", "disable", "--no-test",
    ]);
    assert!(out.contains("Added connection"), "{out}");
}

/// Sharing is on unless a connection opts out, so a connection that never
/// mentions `reuse` still gets a keeper.
#[test]
fn sharing_is_on_by_default() {
    let env = Env::new();
    add_without_reuse(&env, "bydefault", 5437);

    let shown = env.run(&["conn", "show", "bydefault"]);
    assert!(shown.contains("shared tunnel"), "{shown}");
    assert!(shown.contains("(default)"), "{shown}");

    // No --reuse was ever passed, so nothing is written to the config: an
    // absent key has to keep meaning "use the default".
    let cfg = fs::read_to_string(env.home.join("config.toml")).unwrap();
    assert!(!cfg.contains("reuse"), "{cfg}");

    let out = env.run(&["tunnel", "open", "bydefault"]);
    assert!(out.contains("is up at"), "{out}");
    assert_eq!(env.keepers("bydefault").len(), 1, "{out}");
    env.run(&["tunnel", "close", "bydefault"]);

    // And opting out survives a save, rather than reverting to the default.
    env.run(&["conn", "edit", "bydefault", "--reuse", "off"]);
    let cfg = fs::read_to_string(env.home.join("config.toml")).unwrap();
    assert!(cfg.contains("reuse = \"off\""), "{cfg}");
    let shown = env.run(&["conn", "show", "bydefault"]);
    assert!(shown.contains("reuse:           off"), "{shown}");
}

#[test]
fn a_shared_tunnel_is_published_borrowed_and_expired() {
    let env = Env::new();
    add(&env, "shared", 5432, "3s");

    // --- opened once, published for others -------------------------------
    let out = env.run(&["tunnel", "open", "shared"]);
    assert!(out.contains("is up at"), "{out}");
    assert!(env.lease("shared").exists(), "no lease was published:\n{out}");
    assert!(env.socket("shared", 5432).exists(), "no socket:\n{out}");
    assert_eq!(env.keepers("shared").len(), 1, "expected one keeper:\n{out}");
    assert_eq!(env.stub_sshs().len(), 1, "expected one ssh:\n{out}");

    // The lease is what a borrower reads, so it must describe the socket.
    let lease = fs::read_to_string(env.lease("shared")).unwrap();
    assert!(lease.contains("socket"), "{lease}");
    assert!(lease.contains("\"idle_timeout_secs\": 3"), "{lease}");

    // --- status shows it --------------------------------------------------
    let status = env.run(&["tunnel", "status"]);
    assert!(status.contains("shared"), "{status}");
    assert!(status.contains("ssh"), "{status}");

    // --- borrowing does not disturb it -----------------------------------
    // The query cannot succeed (the stub socket speaks no Postgres) but it must
    // borrow the tunnel, and must not tear it down on the way out.
    let out = env.run(&["query", "shared", "select 1"]);
    assert!(
        env.socket("shared", 5432).exists(),
        "a borrower deleted the keeper's socket:\n{out}"
    );
    assert_eq!(env.keepers("shared").len(), 1, "{out}");
    assert_eq!(env.stub_sshs().len(), 1, "{out}");

    // --- left alone, everything goes -------------------------------------
    wait_until("the keeper to expire", Duration::from_secs(20), || {
        env.keepers("shared").is_empty()
    });
    assert!(!env.lease("shared").exists(), "the lease outlived the keeper");
    assert!(
        !env.socket("shared", 5432).exists(),
        "the socket outlived the keeper"
    );
    assert!(
        env.stub_sshs().is_empty(),
        "ssh outlived its keeper: {:?}",
        env.stub_sshs()
    );
    let status = env.run(&["tunnel", "status"]);
    assert!(status.contains("No shared tunnels"), "{status}");
}

#[test]
fn close_takes_a_tunnel_down_immediately() {
    let env = Env::new();
    // A long idle timeout, so only an explicit close can end this.
    add(&env, "closeme", 5433, "10m");
    env.run(&["tunnel", "open", "closeme"]);
    assert_eq!(env.keepers("closeme").len(), 1);

    let out = env.run(&["tunnel", "close", "closeme"]);
    assert!(out.contains("Closed"), "{out}");
    wait_until("the keeper to exit", Duration::from_secs(10), || {
        env.keepers("closeme").is_empty() && env.stub_sshs().is_empty()
    });
    assert!(!env.lease("closeme").exists());
    assert!(!env.socket("closeme", 5433).exists());

    // Closing again is not an error, just nothing to do.
    let out = env.run(&["tunnel", "close", "closeme"]);
    assert!(out.contains("No shared tunnel"), "{out}");
}

/// A keeper killed with SIGKILL runs no cleanup, so its `ssh` is orphaned and
/// its lease is left behind. The next query has to notice both.
#[test]
fn a_killed_keeper_leaves_no_orphan_behind() {
    let env = Env::new();
    add(&env, "orphan", 5434, "10m");
    env.run(&["tunnel", "open", "orphan"]);
    let keeper = env.keepers("orphan");
    assert_eq!(keeper.len(), 1);
    let orphaned_ssh = env.stub_sshs();
    assert_eq!(orphaned_ssh.len(), 1);

    Command::new("kill")
        .arg("-9")
        .arg(keeper[0].to_string())
        .output()
        .unwrap();
    wait_until("the keeper to die", Duration::from_secs(5), || {
        env.keepers("orphan").is_empty()
    });
    assert!(env.lease("orphan").exists(), "the stale lease should remain");

    // Opening again must reap the orphan rather than stack a second forward.
    let out = env.run(&["tunnel", "open", "orphan"]);
    assert!(out.contains("is up at"), "{out}");
    wait_until("the orphaned ssh to be reaped", Duration::from_secs(10), || {
        let now = env.stub_sshs();
        now.len() == 1 && now != orphaned_ssh
    });
    assert_eq!(env.keepers("orphan").len(), 1, "{out}");
    env.run(&["tunnel", "close", "orphan"]);
}

/// Without `reuse` nothing is shared: no keeper, no lease, nothing that
/// outlives the command. This is the default, and the whole point of it.
#[test]
fn without_reuse_nothing_outlives_the_process() {
    let env = Env::new();
    add(&env, "ephemeral", 5435, "off");

    let out = env.run(&["tunnel", "open", "ephemeral"]);
    assert!(out.contains("nothing to open"), "{out}");

    // A query opens its own forward and takes it with it.
    let out = env.run(&["query", "ephemeral", "select 1"]);
    assert!(!env.lease("ephemeral").exists(), "{out}");
    assert!(env.keepers("ephemeral").is_empty(), "{out}");
    wait_until("the ephemeral ssh to exit", Duration::from_secs(5), || {
        env.stub_sshs().is_empty()
    });

    // `tunnel test` must leave nothing behind either, even for a connection
    // that *does* share: it is a diagnostic, not a way to start something.
    add(&env, "shares", 5436, "10m");
    let out = env.run(&["tunnel", "test", "shares"]);
    assert!(out.contains("leaves nothing running"), "{out}");
    assert!(!env.lease("shares").exists(), "{out}");
    assert!(env.keepers("shares").is_empty(), "{out}");
}
