//! AWS Systems Manager (Session Manager) port forwards.
//!
//! The SSH path in `tunnel.rs` shells out to the real `ssh`; this one shells out
//! to the real `aws ssm start-session`, for the same reason and one extra one.
//!
//! **Why not the AWS SDK.** `ssm:StartSession` does not return a byte stream —
//! it returns a WebSocket URL plus a token, and the traffic over that socket is
//! AWS's own message-gateway protocol: a binary framing with its own handshake,
//! sequence numbers, per-message acknowledgements and channel multiplexing.
//! No AWS SDK implements that half; the only first-party implementation is
//! `session-manager-plugin`, which is exactly what the `aws` CLI shells out to.
//! Calling `StartSession` from `aws-sdk-ssm` would leave us re-implementing an
//! undocumented protocol to get the actual forward. Shelling out also means SSO
//! sessions, `credential_process`, assumed roles and MFA keep working exactly as
//! they already do in your terminal, with nothing re-implemented.
//!
//! **What differs from the SSH path.** Session Manager's local end is always a
//! loopback TCP port — the plugin binds `localhost:<localPortNumber>` and there
//! is no Unix-socket equivalent to ask for. So an SSM connection cannot have the
//! SSH path's "no TCP port exists at all" property: while the tunnel is up, any
//! local user can connect to that port. psqlx picks a random free port and
//! drops the session when the tunnel's lifetime ends — after the idle timeout
//! for a shared tunnel, or immediately for `reuse = "off"` — but a read-only
//! database role is the real answer, same as it is for a hand-run
//! `aws ssm start-session`.

use crate::config::SsmConfig;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Forwards a port the instance itself listens on.
const DOC_LOCAL: &str = "AWS-StartPortForwardingSession";
/// Forwards to a host the *instance* can reach (an RDS endpoint, say).
const DOC_REMOTE: &str = "AWS-StartPortForwardingSessionToRemoteHost";

/// How long a resolved name → instance-id mapping is trusted. Long enough that
/// a burst of agent queries pays for one `DescribeInstances`, short enough that
/// a replaced instance is picked up without thinking about it. A stale id is
/// also detected and retried immediately — see `looks_stale`.
const CACHE_TTL: Duration = Duration::from_secs(6 * 60 * 60);

/// A resolved instance. `cached` matters on failure: a session that fails
/// against a *cached* id is worth one retry with a fresh lookup.
#[derive(Debug)]
pub struct Instance {
    pub id: String,
    pub cached: bool,
}

pub fn require_tools() -> Result<()> {
    if !crate::tunnel::on_path("aws") {
        bail!(
            "`aws` was not found on PATH; psqlx needs the AWS CLI to open a Session Manager \
             forward (brew install awscli)"
        );
    }
    // `aws ssm start-session` shells out to this. Without it every session dies
    // immediately with a message about the plugin, which is easy to miss.
    if !crate::tunnel::on_path("session-manager-plugin") {
        bail!(
            "`session-manager-plugin` was not found on PATH; the AWS CLI needs it to run a \
             Session Manager forward (brew install --cask session-manager-plugin)"
        );
    }
    Ok(())
}

/// The `aws ssm start-session` invocation for one forward.
///
/// `db_host`/`db_port` are the database as seen *from the instance*, matching
/// what `host`/`port` mean on an SSH-tunnelled connection.
pub fn session_command(
    cfg: &SsmConfig,
    instance_id: &str,
    db_host: &str,
    db_port: u16,
    local_port: u16,
) -> Command {
    let mut cmd = Command::new("aws");
    push_global_args(&mut cmd, cfg);

    let mut params = serde_json::Map::new();
    params.insert(
        "portNumber".into(),
        serde_json::json!([db_port.to_string()]),
    );
    params.insert(
        "localPortNumber".into(),
        serde_json::json!([local_port.to_string()]),
    );
    let doc = if is_on_instance(db_host) {
        DOC_LOCAL
    } else {
        params.insert("host".into(), serde_json::json!([db_host]));
        DOC_REMOTE
    };

    cmd.arg("ssm")
        .arg("start-session")
        .arg("--target")
        .arg(instance_id)
        .arg("--document-name")
        .arg(doc)
        .arg("--parameters")
        .arg(serde_json::Value::Object(params).to_string());
    cmd
}

/// Is this the instance's own loopback, rather than a second hop?
fn is_on_instance(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "" | "localhost" | "127.0.0.1" | "::1" | "[::1]"
    )
}

fn push_global_args(cmd: &mut Command, cfg: &SsmConfig) {
    if let Some(p) = &cfg.profile {
        cmd.arg("--profile").arg(p);
    }
    if let Some(r) = &cfg.region {
        cmd.arg("--region").arg(r);
    }
    // A pager would swallow output and wait for a keypress that never comes.
    cmd.env("AWS_PAGER", "");
}

/// Lines the plugin prints once the local port is actually listening.
pub fn is_ready_line(line: &str) -> bool {
    line.contains("Waiting for connections") || line.contains("opened for sessionId")
}

/// Did this failure look like "that instance id is not a thing any more"?
/// True after an instance is replaced and a cached id points at the old one.
pub fn looks_stale(output: &str) -> bool {
    let o = output.to_ascii_lowercase();
    o.contains("targetnotconnected")
        || o.contains("invalidinstanceid")
        || o.contains("is not connected")
}

/// Turn an `aws`/plugin failure into the one command that fixes it. Their error
/// text is accurate but says nothing about what to do next.
pub fn hint(cfg: &SsmConfig, output: &str) -> Option<String> {
    let o = output.to_ascii_lowercase();
    let profile = match &cfg.profile {
        Some(p) => format!(" --profile {p}"),
        None => String::new(),
    };
    if o.contains("expired")
        || o.contains("reauthenticate")
        || o.contains("invalidclienttokenid")
        || o.contains("security token included in the request is invalid")
        || o.contains("unable to locate credentials")
        || o.contains("credentials could not be refreshed")
    {
        // The CLI names the command it wants — `aws login` for a profile with a
        // `login_session`, `aws sso login` for an SSO one. Use its wording when
        // it says, rather than guessing which kind of profile this is.
        let cmd = if o.contains("sso login") {
            format!("aws sso login{profile}")
        } else if o.contains("aws login") {
            format!("aws login{profile}")
        } else {
            format!("aws login{profile}  (or `aws sso login{profile}`, if this profile uses SSO)")
        };
        return Some(format!(
            "Your AWS credentials have expired or are not usable. Run: {cmd}"
        ));
    }
    if o.contains("must specify a region") || o.contains("could not connect to the endpoint url") {
        return Some(
            "No AWS region resolved. Set one on the connection with \
             `psqlx conn set-ssm <name> --aws-region <region>`, or export AWS_REGION."
                .into(),
        );
    }
    if o.contains("targetnotconnected") {
        return Some(
            "The instance exists but no SSM agent is checked in from it. Check \
             `aws ssm describe-instance-information` and the instance's IAM role \
             (AmazonSSMManagedInstanceCore)."
                .into(),
        );
    }
    if o.contains("accessdenied") || o.contains("not authorized") {
        return Some(
            "IAM refused the session. It needs ssm:StartSession on the instance plus the \
             port-forwarding document."
                .into(),
        );
    }
    if o.contains("session-manager-plugin") {
        return Some(
            "Install the plugin the AWS CLI needs: brew install --cask session-manager-plugin".into(),
        );
    }
    if o.contains("address already in use") {
        return Some("The local port was taken between psqlx picking it and the plugin binding it. Retry.".into());
    }
    None
}

// ---------------------------------------------------------------------------
// Name → instance id
// ---------------------------------------------------------------------------

/// Resolve `target` to an instance id.
///
/// An `i-…` id is used as-is and costs nothing. A name is looked up against the
/// EC2 `Name` tag, exactly the way the console shows it, so a redeployed
/// instance keeps working without editing the connection.
pub fn resolve(cfg: &SsmConfig) -> Result<Instance> {
    let query = cfg.target.trim();
    if query.is_empty() {
        bail!("this connection's ssm.target is empty; set an instance id or Name tag");
    }
    if is_instance_id(query) {
        return Ok(Instance {
            id: query.to_string(),
            cached: false,
        });
    }
    if let Some(id) = cached(cfg, query) {
        return Ok(Instance { id, cached: true });
    }
    let found = describe(cfg, query)?;
    let id = pick(cfg, query, &found)?;
    remember(cfg, query, &id);
    Ok(Instance { id, cached: false })
}

/// One row of `psqlx tunnel instances`.
pub struct Listed {
    pub name: String,
    pub id: String,
    /// Is an SSM agent currently checked in? Only these can take a session.
    pub online: bool,
}

pub fn list(cfg: &SsmConfig, filter: &str) -> Result<Vec<Listed>> {
    require_tools()?;
    let found = describe(cfg, filter.trim())?;
    let online = online_ids(cfg);
    let mut rows: Vec<Listed> = found
        .iter()
        .map(|(name, id)| Listed {
            name: if name.is_empty() || name == "None" {
                "(unnamed)".into()
            } else {
                name.clone()
            },
            id: id.clone(),
            online: online.contains(id),
        })
        .collect();

    // SSM can see instances this account cannot read tags for (another
    // account's, or an on-premises box), so an id with no name still belongs in
    // the list — it is a target you could actually connect to.
    if filter.trim().is_empty() {
        for id in &online {
            if !found.iter().any(|(_, known)| known == id) {
                rows.push(Listed {
                    name: "(unnamed)".into(),
                    id: id.clone(),
                    online: true,
                });
            }
        }
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name).then(a.id.cmp(&b.id)));
    Ok(rows)
}

/// Instance ids an SSM agent is currently checking in from. Best effort: a
/// missing `ssm:DescribeInstanceInformation` permission should not stop the
/// listing, it just means the status column is unknown.
fn online_ids(cfg: &SsmConfig) -> Vec<String> {
    let mut cmd = Command::new("aws");
    push_global_args(&mut cmd, cfg);
    let out = cmd
        .arg("ssm")
        .arg("describe-instance-information")
        .arg("--query")
        .arg("InstanceInformationList[?PingStatus==`Online`].InstanceId")
        .arg("--output")
        .arg("text")
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(o) if o.status.success() => String::from_utf8_lossy(&o.stdout)
            .split_whitespace()
            .map(|s| s.to_string())
            .collect(),
        _ => Vec::new(),
    }
}

pub fn is_instance_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("i-") else {
        return false;
    };
    !rest.is_empty() && rest.chars().all(|c| c.is_ascii_hexdigit())
}

/// Running instances whose `Name` tag contains `query` ("" = all), as
/// `(name, instance id)`.
fn describe(cfg: &SsmConfig, query: &str) -> Result<Vec<(String, String)>> {
    let mut cmd = Command::new("aws");
    push_global_args(&mut cmd, cfg);
    cmd.arg("ec2")
        .arg("describe-instances")
        .arg("--filters")
        .arg(format!("Name=tag:Name,Values=*{query}*"))
        .arg("Name=instance-state-name,Values=running")
        .arg("--query")
        .arg("Reservations[].Instances[].[Tags[?Key==`Name`]|[0].Value,InstanceId]")
        .arg("--output")
        .arg("text")
        .stdin(Stdio::null());

    let out = cmd
        .output()
        .context("failed to run `aws ec2 describe-instances` to resolve the instance name")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
        let mut msg = if query.is_empty() {
            format!("cannot list EC2 instances{}", where_clause(cfg))
        } else {
            format!(
                "cannot resolve '{query}' to an instance id{}",
                where_clause(cfg)
            )
        };
        if !err.is_empty() {
            msg.push_str(&format!(":\n{err}"));
        }
        if let Some(h) = hint(cfg, &err) {
            msg.push_str(&format!("\n\n{h}"));
        }
        if !query.is_empty() {
            msg.push_str(
                "\n\nResolving by name needs ec2:DescribeInstances. Without it, set the instance \
                 id directly:\n  psqlx conn set-ssm <name> --target i-0123456789abcdef0",
            );
        }
        bail!(msg);
    }

    // `--output text` is tab-separated: "<Name tag>\t<instance id>". A name can
    // contain spaces, so split on tabs rather than whitespace.
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(text
        .lines()
        .filter_map(|l| l.split_once('\t'))
        .map(|(n, i)| (n.trim().to_string(), i.trim().to_string()))
        .filter(|(_, i)| is_instance_id(i))
        .collect())
}

/// Which of the matches is *the* instance the user meant.
fn pick(cfg: &SsmConfig, query: &str, found: &[(String, String)]) -> Result<String> {
    // An exact Name tag beats a partial one, so an instance whose name is a
    // prefix of another's stays reachable.
    let exact: Vec<&(String, String)> = found.iter().filter(|(n, _)| n == query).collect();
    let candidates: Vec<&(String, String)> = if exact.is_empty() {
        found.iter().collect()
    } else {
        exact
    };

    match candidates.len() {
        1 => Ok(candidates[0].1.clone()),
        0 => bail!(
            "no running instance has '{query}' in its Name tag{}.\n\
             Check the name, the profile and the region, or see what is reachable with:\n  \
             psqlx tunnel instances",
            where_clause(cfg)
        ),
        _ => {
            let list = candidates
                .iter()
                .map(|(n, i)| format!("  {n:<28} {i}"))
                .collect::<Vec<_>>()
                .join("\n");
            bail!(
                "'{query}' matches more than one running instance{}:\n{list}\n\
                 Name it more exactly, or use the instance id.",
                where_clause(cfg)
            )
        }
    }
}

/// " (profile lawdify, region ap-southeast-1)" — the two settings that make a
/// lookup come back empty for reasons that have nothing to do with the name.
fn where_clause(cfg: &SsmConfig) -> String {
    let region = cfg
        .region
        .clone()
        .or_else(|| std::env::var("AWS_REGION").ok())
        .or_else(|| std::env::var("AWS_DEFAULT_REGION").ok());
    let profile = cfg
        .profile
        .clone()
        .or_else(|| std::env::var("AWS_PROFILE").ok());
    match (profile, region) {
        (None, None) => String::new(),
        (p, r) => format!(
            " (profile {}, region {})",
            p.unwrap_or_else(|| "default".into()),
            r.unwrap_or_else(|| "from aws config".into())
        ),
    }
}

// ---------------------------------------------------------------------------
// Name cache
// ---------------------------------------------------------------------------
//
// Only ever holds public identifiers — an instance id and the name you typed —
// so it is safe to read and safe to delete. Deleting it costs one extra
// DescribeInstances call.

#[derive(Debug, Default, Serialize, Deserialize)]
struct Cache {
    #[serde(default)]
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Serialize, Deserialize)]
struct Entry {
    id: String,
    /// Unix seconds.
    at: u64,
}

fn cache_path() -> Result<std::path::PathBuf> {
    Ok(crate::config::base_dir()?.join("ssm-cache.json"))
}

fn cache_key(cfg: &SsmConfig, query: &str) -> String {
    format!(
        "{}|{}|{query}",
        cfg.profile.as_deref().unwrap_or(""),
        cfg.region.as_deref().unwrap_or("")
    )
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_cache() -> Cache {
    cache_path()
        .ok()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

/// A fresh id for this (profile, region, name), if there is one. Every failure
/// here — unreadable file, corrupt JSON, clock going backwards — just means "no
/// cache", never an error to the caller.
fn cached(cfg: &SsmConfig, query: &str) -> Option<String> {
    let e = load_cache().entries.remove(&cache_key(cfg, query))?;
    let age = now().saturating_sub(e.at);
    (age <= CACHE_TTL.as_secs() && is_instance_id(&e.id)).then_some(e.id)
}

fn remember(cfg: &SsmConfig, query: &str, id: &str) {
    let mut cache = load_cache();
    cache.entries.insert(
        cache_key(cfg, query),
        Entry {
            id: id.to_string(),
            at: now(),
        },
    );
    let _ = write_cache(&cache);
}

/// Drop a mapping that turned out to be stale, so the next lookup is fresh.
pub fn forget(cfg: &SsmConfig) {
    let query = cfg.target.trim();
    let mut cache = load_cache();
    if cache.entries.remove(&cache_key(cfg, query)).is_some() {
        let _ = write_cache(&cache);
    }
}

fn write_cache(cache: &Cache) -> Result<()> {
    crate::config::ensure_base_dir()?;
    let path = cache_path()?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, serde_json::to_string_pretty(cache)?)?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(target: &str) -> SsmConfig {
        SsmConfig {
            target: target.into(),
            profile: None,
            region: None,
        }
    }

    #[test]
    fn recognises_instance_ids() {
        assert!(is_instance_id("i-0123456789abcdef0"));
        assert!(is_instance_id("i-0abc1234"));
        assert!(!is_instance_id("i-"));
        assert!(!is_instance_id("insurance-prod"));
        // A Name tag that merely starts with "i-" is not an id.
        assert!(!is_instance_id("i-am-a-name"));
    }

    /// An id needs no AWS call at all, so a connection stays usable without
    /// ec2:DescribeInstances.
    #[test]
    fn ids_resolve_without_calling_aws() {
        let r = resolve(&cfg("i-0123456789abcdef0")).unwrap();
        assert_eq!(r.id, "i-0123456789abcdef0");
        assert!(!r.cached);
    }

    #[test]
    fn empty_target_is_rejected() {
        assert!(resolve(&cfg("  ")).unwrap_err().to_string().contains("empty"));
    }

    /// The database address is interpreted the same way as on an SSH tunnel:
    /// relative to the far end. Loopback means "on the instance"; anything else
    /// is a second hop and needs the other document.
    #[test]
    fn picks_the_document_from_the_database_host() {
        let local = session_command(&cfg("i-0abc"), "i-0abc", "127.0.0.1", 5432, 15432);
        let args: Vec<String> = local
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&DOC_LOCAL.to_string()), "{args:?}");
        assert!(args.iter().any(|a| a.contains("\"localPortNumber\":[\"15432\"]")), "{args:?}");
        assert!(!args.iter().any(|a| a.contains("\"host\"")), "{args:?}");

        let remote = session_command(&cfg("i-0abc"), "i-0abc", "db.internal", 5432, 15432);
        let args: Vec<String> = remote
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.contains(&DOC_REMOTE.to_string()), "{args:?}");
        assert!(args.iter().any(|a| a.contains("\"host\":[\"db.internal\"]")), "{args:?}");
    }

    #[test]
    fn profile_and_region_are_passed_through() {
        let c = SsmConfig {
            target: "i-0abc".into(),
            profile: Some("lawdify".into()),
            region: Some("ap-southeast-1".into()),
        };
        let args: Vec<String> = session_command(&c, "i-0abc", "localhost", 5432, 1234)
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args[0], "--profile");
        assert_eq!(args[1], "lawdify");
        assert_eq!(args[2], "--region");
        assert_eq!(args[3], "ap-southeast-1");
    }

    /// An exact Name tag has to win: without that, a VM called `insurance`
    /// becomes unreachable the day someone adds `insurance-staging`.
    #[test]
    fn exact_name_beats_a_partial_match() {
        let found = vec![
            ("insurance".to_string(), "i-0aaa".to_string()),
            ("insurance-staging".to_string(), "i-0bbb".to_string()),
        ];
        assert_eq!(pick(&cfg(""), "insurance", &found).unwrap(), "i-0aaa");

        let err = pick(&cfg(""), "insur", &found).unwrap_err().to_string();
        assert!(err.contains("more than one"), "got: {err}");
        assert!(err.contains("i-0bbb"), "the candidates should be listed: {err}");

        let err = pick(&cfg(""), "nope", &[]).unwrap_err().to_string();
        assert!(err.contains("tunnel instances"), "got: {err}");
    }

    #[test]
    fn readiness_markers_match_the_plugin() {
        assert!(is_ready_line("Port 15432 opened for sessionId zihao-0123456789."));
        assert!(is_ready_line("Waiting for connections..."));
        assert!(!is_ready_line("Starting session with SessionId: zihao-0123456789"));
    }

    #[test]
    fn stale_ids_are_recognised() {
        assert!(looks_stale(
            "An error occurred (TargetNotConnected) when calling the StartSession operation"
        ));
        assert!(!looks_stale("An error occurred (AccessDeniedException)"));
    }

    #[test]
    fn hints_name_the_fix() {
        let c = SsmConfig {
            target: "i-0abc".into(),
            profile: Some("lawdify".into()),
            region: None,
        };
        // The CLI's own wording decides which login command is suggested.
        let h = hint(&c, "Error loading SSO Token: Token has expired, run aws sso login").unwrap();
        assert!(h.contains("aws sso login --profile lawdify"), "got: {h}");
        let h = hint(
            &c,
            "Your session has expired. Please reauthenticate using 'aws login'.",
        )
        .unwrap();
        assert!(h.contains("Run: aws login --profile lawdify"), "got: {h}");
        let h = hint(&c, "You must specify a region.").unwrap();
        assert!(h.contains("--aws-region"), "got: {h}");
        assert!(hint(&c, "some unrelated failure").is_none());
    }
}
