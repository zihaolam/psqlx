//! Config file handling: `~/.psqlx/config.toml`.
//!
//! The config never contains a password. Secrets live in the OS keychain, an
//! env var, or a shell command that fetches them on demand.

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::time::Duration;

pub const APP_NAME: &str = "psqlx";

/// `$PSQLX_HOME`, else `~/.psqlx`.
pub fn base_dir() -> Result<PathBuf> {
    if let Ok(p) = std::env::var("PSQLX_HOME") {
        if !p.is_empty() {
            return Ok(PathBuf::from(p));
        }
    }
    let home = dirs::home_dir().ok_or_else(|| anyhow!("cannot determine home directory"))?;
    Ok(home.join(".psqlx"))
}

pub fn ensure_base_dir() -> Result<PathBuf> {
    let dir = base_dir()?;
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    // Best effort: keep the whole tree owner-only.
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    Ok(dir)
}

pub fn config_path() -> Result<PathBuf> {
    Ok(base_dir()?.join("config.toml"))
}

/// Where tunnel sockets and ssh control sockets live. Mode 0700.
///
/// Unix socket paths max out around 104 bytes on macOS, and both the forward
/// socket and the ssh control socket live here, so this needs to stay short.
pub fn run_dir() -> Result<PathBuf> {
    let dir = ensure_base_dir()?.join("run");
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_connection: Option<String>,
    #[serde(default)]
    pub connections: BTreeMap<String, Connection>,
}

impl Config {
    pub fn load() -> Result<Config> {
        let path = config_path()?;
        if !path.exists() {
            return Ok(Config::default());
        }
        let text = fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }

    pub fn save(&self) -> Result<()> {
        ensure_base_dir()?;
        let path = config_path()?;
        let text = toml::to_string_pretty(self).context("serializing config")?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, text).with_context(|| format!("writing {}", tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &path).with_context(|| format!("installing {}", path.display()))?;
        Ok(())
    }

    /// Resolve a connection by name, falling back to `default_connection`.
    pub fn resolve<'a>(&'a self, name: Option<&str>) -> Result<(String, &'a Connection)> {
        let name = match name {
            Some(n) => n.to_string(),
            None => self.default_connection.clone().ok_or_else(|| {
                anyhow!("no connection given and no default is set (run `psqlx conn default <name>`)")
            })?,
        };
        let conn = self.connections.get(&name).ok_or_else(|| {
            let known: Vec<_> = self.connections.keys().cloned().collect();
            if known.is_empty() {
                anyhow!("unknown connection '{name}'; no connections configured yet (run `psqlx conn add <name>`)")
            } else {
                anyhow!("unknown connection '{name}'; known: {}", known.join(", "))
            }
        })?;
        Ok((name, conn))
    }
}

/// Idle timeout for a tunnel when the connection does not say otherwise.
///
/// Sharing is the default because the alternative costs a full SSH handshake
/// or — worse — a whole Session Manager session per query, and an agent runs a
/// lot of queries. What that trades away is written up in the README: while a
/// shared tunnel is up, it is a standing forward. Two minutes covers a burst of
/// agent work and expires long before you have forgotten about it.
///
/// `reuse = "off"` on a connection restores one tunnel per query.
pub const DEFAULT_REUSE: &str = "120s";

fn default_port() -> u16 {
    5432
}
fn default_sslmode() -> String {
    "prefer".into()
}
fn default_connect_timeout() -> String {
    "10s".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Connection {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Postgres host as reachable from this machine. If you run your own SSH
    /// tunnel, point this at the local end of it (e.g. 127.0.0.1).
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    pub database: String,
    pub user: String,
    #[serde(default)]
    pub password: PasswordSource,
    /// disable | prefer | require | verify-ca | verify-full
    #[serde(default = "default_sslmode")]
    pub sslmode: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sslrootcert: Option<String>,
    #[serde(default = "default_connect_timeout")]
    pub connect_timeout: String,
    /// When set, psqlx opens the SSH forward itself instead of expecting one to
    /// already exist. `host`/`port` above are then resolved *from the SSH host*.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssh: Option<SshConfig>,
    /// Same idea, through AWS Session Manager instead of SSH. Mutually
    /// exclusive with `ssh`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssm: Option<SsmConfig>,
    /// Keep the tunnel up between invocations, and tear it down after this
    /// long with nothing using it (e.g. `"120s"`, or `"off"`).
    ///
    /// Unset means [`DEFAULT_REUSE`]. `"off"` is stored as a value rather than
    /// by removing the key, because an absent key means "use the default" —
    /// deleting it would turn sharing back on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reuse: Option<String>,
    #[serde(default)]
    pub policy: Policy,
}

/// How psqlx reaches the database.
#[derive(Debug)]
pub enum Transport<'a> {
    /// `host`/`port` are reachable from this machine already.
    Direct,
    Ssh(&'a SshConfig),
    Ssm(&'a SsmConfig),
}

impl Connection {
    pub fn connect_timeout(&self) -> Result<Duration> {
        parse_duration(&self.connect_timeout).context("connect_timeout")
    }

    /// Which forward, if any, this connection needs.
    ///
    /// `ssh` and `ssm` are two ways to answer the same question, so having both
    /// is a config error rather than something to resolve by precedence — a
    /// silent winner would tunnel through a host the reader did not expect.
    pub fn transport(&self) -> Result<Transport<'_>> {
        match (&self.ssh, &self.ssm) {
            (Some(_), Some(_)) => bail!(
                "this connection has both an `ssh` and an `ssm` tunnel configured, and they are \
                 alternatives.\nKeep one: `psqlx conn set-ssh <name> --none` or \
                 `psqlx conn set-ssm <name> --none`."
            ),
            (Some(ssh), None) => Ok(Transport::Ssh(ssh)),
            (None, Some(ssm)) => Ok(Transport::Ssm(ssm)),
            (None, None) => Ok(Transport::Direct),
        }
    }

    /// How long a shared tunnel may sit idle before it is torn down, or `None`
    /// if this connection does not share tunnels at all.
    ///
    /// A zero duration is treated as "off" rather than "expire instantly",
    /// which is what someone writing `reuse = "0s"` means.
    pub fn reuse_timeout(&self) -> Result<Option<Duration>> {
        let raw = self.reuse.as_deref().unwrap_or(DEFAULT_REUSE).trim();
        if raw.is_empty()
            || matches!(
                raw.to_ascii_lowercase().as_str(),
                "off" | "none" | "no" | "false"
            )
        {
            return Ok(None);
        }
        let d = parse_duration(raw).context("reuse")?;
        Ok(if d.is_zero() { None } else { Some(d) })
    }

    /// Is this connection using the built-in idle timeout rather than one
    /// somebody chose? Only affects how settings are printed.
    pub fn reuse_is_default(&self) -> bool {
        self.reuse.is_none()
    }

    /// One-line summary, safe to print (never contains a secret).
    pub fn summary(&self) -> String {
        let base = format!("{}@{}:{}/{}", self.user, self.host, self.port, self.database);
        match (&self.ssh, &self.ssm) {
            (Some(s), _) => format!("{base} via ssh:{}", s.target()),
            (None, Some(s)) => format!("{base} via ssm:{}", s.target),
            (None, None) => base,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "kebab-case")]
pub enum PasswordSource {
    /// No password (peer/trust auth, or a .pgpass on the tunnel host).
    None,
    /// OS keychain, under service `psqlx`, account = connection name.
    Keyring,
    /// Read from an environment variable at query time.
    Env { var: String },
    /// Run a shell command and use its stdout (e.g. `op read op://...`).
    Command { command: String },
}

impl Default for PasswordSource {
    fn default() -> Self {
        PasswordSource::None
    }
}

impl PasswordSource {
    pub fn label(&self) -> String {
        match self {
            PasswordSource::None => "none".into(),
            PasswordSource::Keyring => "keychain".into(),
            PasswordSource::Env { var } => format!("env:{var}"),
            PasswordSource::Command { .. } => "command".into(),
        }
    }
}

// ---------------------------------------------------------------------------
// SSH
// ---------------------------------------------------------------------------

/// What the local end of the forward is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ForwardKind {
    /// A Unix domain socket under `~/.psqlx/run/`. No TCP port exists at all,
    /// so nothing can reach the database by connecting to localhost. The default.
    Socket,
    /// A loopback TCP port. Needed if you want end-to-end TLS to the database,
    /// or if your setup cannot use Unix socket forwards.
    Tcp,
}

impl Default for ForwardKind {
    fn default() -> Self {
        ForwardKind::Socket
    }
}

impl ForwardKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            ForwardKind::Socket => "socket",
            ForwardKind::Tcp => "tcp",
        }
    }
    pub fn parse(s: &str) -> Result<ForwardKind> {
        match s.trim().to_ascii_lowercase().as_str() {
            "socket" | "unix" => Ok(ForwardKind::Socket),
            "tcp" | "port" => Ok(ForwardKind::Tcp),
            other => bail!("unknown forward kind '{other}' (want socket or tcp)"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshConfig {
    /// SSH destination: an alias from `~/.ssh/config`, or `user@host`.
    /// Everything in your ssh config for that host still applies — ProxyJump,
    /// IdentityFile, User, Port, agent forwarding.
    pub host: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_file: Option<String>,
    /// Extra `-o Key=Value` options passed straight through to ssh.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub options: Vec<String>,
    #[serde(default)]
    pub forward: ForwardKind,
}

impl SshConfig {
    /// The `user@host` (or bare alias) to hand to ssh.
    pub fn target(&self) -> String {
        match &self.user {
            Some(u) if !self.host.contains('@') => format!("{u}@{}", self.host),
            _ => self.host.clone(),
        }
    }
}

// ---------------------------------------------------------------------------
// AWS SSM (Session Manager)
// ---------------------------------------------------------------------------

/// A forward through AWS Session Manager instead of SSH: no key, no public IP,
/// no open security-group port — IAM only.
///
/// There is no `forward` field. Session Manager's local end is always a
/// loopback TCP port, so the Unix-socket option the SSH path defaults to does
/// not exist here; see `src/ssm.rs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SsmConfig {
    /// An EC2 instance id (`i-…`), or any part of the instance's `Name` tag —
    /// resolved to an id at query time, so a replaced instance needs no edit.
    pub target: String,
    /// AWS profile to use. Unset means whatever credentials the environment
    /// already points at (`AWS_PROFILE`, SSO, an instance role).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Region the instance runs in. Unset means `AWS_REGION` / the region in
    /// your AWS config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub region: Option<String>,
}

// ---------------------------------------------------------------------------
// Policy
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Mode {
    /// SELECT-family only, run inside `BEGIN TRANSACTION READ ONLY` and always
    /// rolled back. The default.
    ReadOnly,
    /// Additionally allows INSERT/UPDATE/DELETE (optionally restricted to
    /// `allow_write_tables`). Still no DDL. Commits only with `--commit`.
    ReadWrite,
    /// Anything goes, including DDL. Commits only with `--commit`.
    Unrestricted,
}

impl Default for Mode {
    fn default() -> Self {
        Mode::ReadOnly
    }
}

impl Mode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Mode::ReadOnly => "read-only",
            Mode::ReadWrite => "read-write",
            Mode::Unrestricted => "unrestricted",
        }
    }

    pub fn parse(s: &str) -> Result<Mode> {
        match s.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "read-only" | "readonly" | "ro" => Ok(Mode::ReadOnly),
            "read-write" | "readwrite" | "rw" => Ok(Mode::ReadWrite),
            "unrestricted" | "all" => Ok(Mode::Unrestricted),
            other => bail!("unknown mode '{other}' (want read-only, read-write, or unrestricted)"),
        }
    }
}

fn default_max_rows() -> usize {
    1000
}
fn default_statement_timeout() -> String {
    "30s".into()
}
fn default_lock_timeout() -> String {
    "5s".into()
}
fn default_max_statements() -> usize {
    20
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub mode: Mode,
    /// Hard cap on rows returned per statement. 0 = unlimited.
    #[serde(default = "default_max_rows")]
    pub max_rows: usize,
    #[serde(default = "default_statement_timeout")]
    pub statement_timeout: String,
    #[serde(default = "default_lock_timeout")]
    pub lock_timeout: String,
    /// Max statements in a single `psqlx query` call. 0 = unlimited.
    #[serde(default = "default_max_statements")]
    pub max_statements: usize,
    /// Reject any query that references these identifiers (table, view or
    /// column names), matched case-insensitively anywhere in the statement.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deny_tables: Vec<String>,
    /// In read-write mode, restrict writes to these tables. Empty = any table.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_write_tables: Vec<String>,
}

impl Default for Policy {
    fn default() -> Self {
        Policy {
            mode: Mode::default(),
            max_rows: default_max_rows(),
            statement_timeout: default_statement_timeout(),
            lock_timeout: default_lock_timeout(),
            max_statements: default_max_statements(),
            deny_tables: Vec::new(),
            allow_write_tables: Vec::new(),
        }
    }
}

impl Policy {
    pub fn statement_timeout_ms(&self) -> Result<u64> {
        Ok(parse_duration(&self.statement_timeout)
            .context("statement_timeout")?
            .as_millis() as u64)
    }
    pub fn lock_timeout_ms(&self) -> Result<u64> {
        Ok(parse_duration(&self.lock_timeout)
            .context("lock_timeout")?
            .as_millis() as u64)
    }
}

/// Parse `30s`, `500ms`, `5m`, `1h`, or a bare number (seconds).
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    if s.is_empty() {
        bail!("empty duration");
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num, unit) = s.split_at(split);
    let n: f64 = num
        .parse()
        .with_context(|| format!("invalid duration '{s}'"))?;
    let mult = match unit.trim() {
        "" | "s" | "sec" | "secs" => 1000.0,
        "ms" => 1.0,
        "m" | "min" | "mins" => 60_000.0,
        "h" | "hr" | "hrs" => 3_600_000.0,
        other => bail!("unknown duration unit '{other}' in '{s}'"),
    };
    Ok(Duration::from_millis((n * mult).round() as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durations() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("10").unwrap(), Duration::from_secs(10));
        assert!(parse_duration("bogus").is_err());
    }

    #[test]
    fn default_policy_is_read_only() {
        assert_eq!(Policy::default().mode, Mode::ReadOnly);
    }

    fn conn(toml_extra: &str) -> Connection {
        let base = r#"
            host = "127.0.0.1"
            port = 5432
            database = "app"
            user = "bot"
        "#;
        toml::from_str(&format!("{base}{toml_extra}")).unwrap()
    }

    #[test]
    fn transport_picks_the_configured_tunnel() {
        assert!(matches!(conn("").transport().unwrap(), Transport::Direct));
        assert!(matches!(
            conn("[ssh]\nhost = \"bastion\"\n").transport().unwrap(),
            Transport::Ssh(_)
        ));
        assert!(matches!(
            conn("[ssm]\ntarget = \"i-0abc\"\n").transport().unwrap(),
            Transport::Ssm(_)
        ));
    }

    /// Two tunnels is a mistake, not a precedence question: picking one silently
    /// would forward through a host the config's reader did not expect.
    #[test]
    fn transport_refuses_both_ssh_and_ssm() {
        let c = conn("[ssh]\nhost = \"bastion\"\n\n[ssm]\ntarget = \"i-0abc\"\n");
        let err = c.transport().unwrap_err().to_string();
        assert!(err.contains("alternatives"), "got: {err}");
    }

    /// Sharing is on unless a connection opts out, and opting out has to
    /// survive a save: `reuse` is absent for "use the default", so "off" is
    /// stored as a value rather than by deleting the key.
    #[test]
    fn sharing_is_the_default_and_off_is_explicit() {
        let default = conn("").reuse_timeout().unwrap();
        assert_eq!(default, Some(parse_duration(DEFAULT_REUSE).unwrap()));
        assert!(conn("").reuse_is_default());

        for off in ["off", "none", "no", "false", "0s", ""] {
            let c = conn(&format!("reuse = \"{off}\"\n"));
            assert_eq!(c.reuse_timeout().unwrap(), None, "reuse = '{off}'");
            assert!(!c.reuse_is_default());
        }

        let explicit = conn("reuse = \"5m\"\n");
        assert_eq!(
            explicit.reuse_timeout().unwrap(),
            Some(Duration::from_secs(300))
        );
        assert!(!explicit.reuse_is_default());

        // Round-trips: an opted-out connection must still be opted out after a
        // save, and the saved form must not be an absent key.
        let text = toml::to_string(&conn("reuse = \"off\"\n")).unwrap();
        assert!(text.contains("reuse = \"off\""), "{text}");
        let back: Connection = toml::from_str(&text).unwrap();
        assert_eq!(back.reuse_timeout().unwrap(), None);
    }

    #[test]
    fn summary_names_the_ssm_target() {
        let s = conn("[ssm]\ntarget = \"insurance-prod\"\n").summary();
        assert_eq!(s, "bot@127.0.0.1:5432/app via ssm:insurance-prod");
    }
}
