# psqlx

Policy-guarded Postgres access for AI agents.

You register a connection once. The password goes to the system keychain. Agents
then run:

```
psqlx query prod "select count(*) from users"
```

They never see a hostname, a username, or a password — and by default they
cannot change anything, because every query runs inside a read-only transaction
that is always rolled back.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/zihaolam/psqlx/main/install.sh | bash
```

That pulls the binary for your platform from the latest [GitHub
release](https://github.com/zihaolam/psqlx/releases), checks it against the
published SHA256, and drops it in `~/.local/bin`. Prebuilt binaries exist for
macOS (Apple silicon and Intel) and Linux (x86_64 and arm64, glibc 2.35+).

```sh
# Somewhere else, or a specific version:
curl -fsSL .../install.sh | bash -s -- --bin-dir /usr/local/bin --version v0.1.0
```

From source, if you have a Rust toolchain:

```sh
cargo install --git https://github.com/zihaolam/psqlx   # or --path . in a checkout
```

The binary lands in `~/.cargo/bin/psqlx`.

## Setup (you do this once)

```sh
psqlx conn add
```

That walks you through it. Every secret is read at a hidden prompt, so nothing
sensitive lands in your shell history:

```
Connection name: prod

Enter the connection details, or paste a postgres:// URL.
Paste a connection URL? [y/N] y
Connection URL (hidden):
  Parsed: postgres://bot:****@127.0.0.1:15432/app?sslmode=disable
Description (optional): prod replica

  name      prod
  target    bot@127.0.0.1:15432/app
  sslmode   disable
  password  keychain (never printed back)
  policy    read-only

Save this connection? [Y/n]
Added connection 'prod' -> bot@127.0.0.1:15432/app
Testing connection... ok — PostgreSQL 15.5, as bot on app
```

Answer `n` to the URL question to enter host / port / database / user
individually, with the password at its own hidden prompt. Either way the
password goes to the keychain and the URL is echoed back redacted so you can
check the rest of it.

For scripted setup you can still pass flags, and anything you supply is simply
not prompted for:

```sh
psqlx conn add prod \
  --host 127.0.0.1 --port 15432 \
  --db app --user readonly_bot --sslmode disable
# still prompts (hidden) for just the password

# fully non-interactive
psqlx conn add prod --host ... --db app --user bot --password-stdin < pw.txt
psqlx conn add prod --host ... --db app --user bot --password-env PGPASSWORD_PROD
```

Avoid `--url 'postgres://user:pass@...'` on the command line — that does put the
password in your history. Use the hidden prompt instead.

## SSH tunnels

If the database sits behind a bastion, psqlx opens the forward itself — you no
longer run `ssh -L` by hand. The wizard asks, or:

```sh
psqlx conn set-ssh prod --host my-bastion      # an alias from ~/.ssh/config
```

`host` is an SSH destination: an alias from `~/.ssh/config`, or `user@host`.
Everything already configured for that host still applies — `ProxyJump`,
`IdentityFile`, `User`, `Port`, agent forwarding — because psqlx shells out to
the real `ssh` rather than reimplementing it.

**One thing changes meaning.** With a tunnel configured, `--host`/`--port` are
the database *as seen from the bastion*, not the local end of a tunnel you
opened:

```sh
# before: you ran `ssh -L 15432:db.internal:5432 bastion` and pointed psqlx at it
psqlx conn add prod --host 127.0.0.1 --port 15432 ...

# now: psqlx does the forwarding, so give it the address the bastion would use
psqlx conn add prod --ssh bastion --host db.internal --port 5432 ...
```

Run this once per host so a host key or key passphrase is dealt with before an
agent hits it (agent queries use `BatchMode`, so they fail fast rather than hang
on a prompt):

```sh
psqlx tunnel test prod
```

### The local end is a Unix socket, not a port

The local end of an SSH forward is a Unix domain socket under `~/.psqlx/run/`,
in a `0700` directory. There is no TCP port even while a query is in flight, so
`psql -h 127.0.0.1 -p ...` has nothing to find, a port scan turns up nothing,
and only processes running as *you* can use it. A hand-run
`ssh -L 15432:...` gives every process on the machine something to connect to;
this does not.

Use `--forward tcp` if you need end-to-end TLS to the database, which a Unix
socket cannot carry.

How long the forward lives is a separate question, and the answer is
[Shared tunnels](#shared-tunnels): by default one tunnel serves consecutive
queries and is dropped 120s after the last one. `--reuse off` gives every query
its own, which is the strictest setting — nothing whatsoever between queries.

**Why there is no SSH multiplexing.** An earlier version kept a multiplexed SSH
master alive between invocations to skip the handshake. That was removed, and a
shared tunnel is deliberately not a revival of it: a master is a standing,
*already authenticated* channel, and any process running as you can borrow it —

```sh
ssh -S ~/.psqlx/run/prod.ssh -O forward -L 127.0.0.1:9999:db:5432 bastion
```

— to tunnel anywhere the bastion can reach, **without needing your key at all**.
A keeper holds one forward to one database address and psqlx never passes
`ControlMaster` or `ControlPath`, so there is no control socket to borrow. That
is the difference between sharing a forward and sharing an authenticated
channel, and it is why one is available and the other is not.

## AWS Session Manager tunnels

If you reach a VM through AWS Session Manager rather than SSH — no key, no
public IP, no open security-group port, IAM only — psqlx can open that forward
instead:

```sh
psqlx tunnel instances                                  # what's reachable
psqlx conn set-ssm prod --target insurance-prod         # Name tag, or an i-… id
psqlx conn set-ssm prod --aws-profile lawdify --aws-region ap-southeast-5
```

`--target` takes an EC2 instance id, or any part of the instance's `Name` tag —
the same thing the console shows. A name is resolved to an id at query time (and
cached for 6h), so a redeployed instance needs no edit. An `i-…` id is used
as-is and needs no `ec2:DescribeInstances` permission.

`--host`/`--port` mean the same thing they do on an SSH tunnel: the database *as
seen from the instance*. Postgres on the instance itself is `127.0.0.1:5432`,
which uses `AWS-StartPortForwardingSession`. Anything else — an RDS endpoint the
instance can reach — is a second hop, and psqlx switches to
`AWS-StartPortForwardingSessionToRemoteHost` on its own:

```sh
# Postgres published on the VM's own loopback
psqlx conn add prod --ssm insurance-prod --host 127.0.0.1 --port 5432 ...

# RDS, reached via the VM
psqlx conn add prod --ssm insurance-prod --host db.abc.rds.amazonaws.com --port 5432 ...
```

Check it once before an agent hits it — this is also where an expired AWS
session shows up as one line telling you which command to run:

```sh
psqlx tunnel test prod
```

**This needs the AWS CLI and `session-manager-plugin` on your PATH**, the same
two tools `aws ssm start-session` needs by hand:

```sh
brew install awscli
brew install --cask session-manager-plugin
```

That is not laziness. `ssm:StartSession` does not hand back a byte stream — it
returns a WebSocket URL and a token, and the traffic over that socket is AWS's
own message-gateway protocol (binary framing, its own handshake, sequence
numbers, per-message acks, channel multiplexing). No AWS SDK implements that
half; `session-manager-plugin` is the only first-party implementation of it, and
shelling out to the CLI is exactly how AWS expects it to be driven. Doing it
"properly" with `aws-sdk-ssm` would mean re-implementing an undocumented
protocol. Going through the CLI also means your SSO or `aws login` session,
`credential_process`, assumed roles and MFA keep working exactly as they already
do in your terminal.

Credentials come from wherever the CLI would find them. `--aws-profile` and
`--aws-region` are stored on the connection so an agent's queries do not depend
on `AWS_PROFILE` being set in whatever shell it happens to run in; leave them off
to use the ambient credentials.

### Two differences from the SSH path

**The local end is a loopback TCP port.** Session Manager can only bind one —
there is no Unix-socket equivalent to ask for — so an SSM connection cannot have
the SSH path's "no port exists at all" property. The port is random and psqlx
drops the session when the tunnel's lifetime ends, but while it is up any local
user can connect to it. A read-only database role is the answer, the same as it
is for a hand-run `aws ssm start-session`.

**A session costs more to set up than an SSH handshake** — an API call plus a
WebSocket handshake, and every query pays it. Measured against an instance in
`ap-southeast-5` from Singapore: **~0.75s** per invocation with an `i-…` target
or a warm name cache, **~1.35s** on the first query after a name resolution
(that's the extra `DescribeInstances`), against ~0.3s for SSH to a nearby host.
Each one would also be a separate entry in your Session Manager history, which
an agent running dozens of queries turns into noise. That is why [shared
tunnels](#shared-tunnels) are the default: you pay this once per burst of
queries, not once per query. `--reuse off` opts out and pays it every time.

Teardown kills the whole process group, not just the child. `aws ssm
start-session` runs `session-manager-plugin` as a separate process, and the
plugin is the one holding the port and the authenticated session — killing only
`aws` would orphan a live forward, which is the one thing this design refuses to
leave behind.

Then check it:

```sh
psqlx conn test prod
psqlx connection list
```

## Shared tunnels

**On by default, 120s idle timeout.** Consecutive queries share one tunnel, and
it is torn down 120 seconds after the last one finishes. Change the timeout, or
opt out entirely, per connection:

```sh
psqlx conn edit prod --reuse 10m      # longer
psqlx conn edit prod --reuse off      # every query opens and closes its own
psqlx conn add prod --ssm insurance-development ...   # 120s, nothing to pass
```

The default is sharing because the alternative costs a full SSH handshake — or
a whole Session Manager session — for every single query, and an agent runs a
lot of queries:

| | `--reuse off` | default |
| --- | --- | --- |
| SSM, per query | ~0.75s | **~0.08s** |
| SSM sessions for 20 queries | 20 | **1** |
| SSH socket forward, per query | ~0.3s | ~0.01s |

Nothing else about a query changes: same policy checks, same read-only
transaction, same audit log. What changes is who owns the forward.

### How it works, and why it is not a daemon

The first query that needs a shared tunnel starts a **keeper**: a detached
`psqlx tunnel keep <connection>` that owns the `ssh` or `aws ssm start-session`
child and publishes the endpoint in `~/.psqlx/run/<conn>.lease.json`. Later
queries read that lease and connect straight to it. When nothing has used the
tunnel for the idle timeout, the keeper takes it down and exits.

Nothing installs it, nothing restarts it, there is no always-on service and no
launchd job: one keeper per shared connection, started on demand, gone on its
own. *Something* has to hold the idle timer — that is all a keeper is.

```sh
psqlx tunnel status              # what is up, how idle, when it expires
psqlx tunnel open prod           # start it now, so the first query is fast
psqlx tunnel close prod          # take it down now
psqlx tunnel close --all
```

```
 connection | via | endpoint        | keeper    | up for | idle | expires in
------------+-----+-----------------+-----------+--------+------+------------
 prod       | ssm | 127.0.0.1:51984 | pid 86251 | 3m 12s | 8s   | 1m 52s
```

Two locks keep "borrow" and "expire" from racing each other. Every borrower
holds a shared `flock` for as long as it holds the tunnel, and reads the lease
only after taking it; the keeper expires the tunnel only while holding that lock
*exclusively*, and deletes the lease before letting go. So a query either sees a
live tunnel or sees none and starts a new one — never one that is halfway
through being torn down. A borrower that crashes releases its lock the moment it
dies, because the kernel owns it, not psqlx.

The edge cases are handled rather than hoped about:

- **A query in flight when the timer expires** keeps the tunnel alive. The
  countdown starts when the last query finishes, not when the first one started.
- **A keeper killed with `kill -9`** runs no cleanup, so its lease records the
  tunnel's process group: the next query reaps the orphan and starts fresh.
- **A tunnel whose `ssh` or session died** is noticed by the keeper within a
  second, and a query that lands in that window checks the endpoint and reopens.
- **Editing the connection** retires a tunnel opened for the old address
  immediately, and a lease that does not match the current config is never
  borrowed — a query cannot be sent to the previous database.
- **`psqlx tunnel test`** never shares, whatever `reuse` says: it opens a
  tunnel, reports, and closes it. A diagnostic that left something running
  would be a surprise; `tunnel open` is how you ask for a keeper.

One thing to know: a keeper inherits the environment of whatever started it, so
an SSM tunnel opened from a shell with `AWS_PROFILE=x` keeps using those
credentials for every later borrower. Pin `--aws-profile` and `--aws-region` on
the connection if you share it, and the answer stops depending on which shell
happened to go first.

### What it costs you

A shared tunnel is a standing forward for as long as it is up, so be clear-eyed
about what that means:

- **SSH with the default socket forward:** the local end is a socket inside a
  `0700` directory, so only processes running as *you* can reach it. No TCP port
  exists and a port scan finds nothing. A modest trade.
- **SSM, or SSH with `--forward tcp`:** the local end is a loopback TCP port and
  *any* local user can connect to it while it is up. That is the same exposure
  as leaving `aws ssm start-session` running in a terminal — which is what most
  people do anyway — but it is now psqlx doing it, so it is worth saying plainly.

What sharing is *not* is SSH multiplexing. A keeper holds one forward to one
database address; psqlx never passes `ControlMaster` or `ControlPath`, so there
is no authenticated control socket another process can ask for new forwards on.
That distinction is why this is implementable at all, and a test asserts those
options never appear in the `ssh` command line.

If that trade is not acceptable for a connection, `psqlx conn edit <conn>
--reuse off` restores one tunnel per query: nothing running between them, no
port, no socket, no authenticated channel. That setting is stored explicitly, so
it survives edits and upgrades rather than reverting to the default.

## What the agent runs

```sh
psqlx connection list                  # which connections exist
psqlx query prod "select 1"            # run SQL
psqlx query prod --format json "..."   # json | csv | markdown | table
psqlx catalog prod                     # every table and its keys, in one call
psqlx catalog prod users orders        # those tables in full
psqlx tables prod                      # list tables and views
psqlx describe prod public.users       # columns, indexes, constraints
psqlx schemas prod
psqlx guide                            # instructions written for the agent
```

`psqlx guide` prints a short brief you can paste into `CLAUDE.md` or an agent's
system prompt.

Queries can also come from a file or stdin, which avoids shell-quoting pain on
anything with nested quotes:

```sh
psqlx query prod -f report.sql
echo "select 1" | psqlx query prod -f -
```

If you set a default connection, the name can be dropped entirely —
`psqlx query "select 1"`. psqlx tells the two apart by shape: a lone argument
containing whitespace, `*` or `;` is treated as SQL, otherwise as a connection
name.

## The schema catalog

A new agent session knows nothing about your schema, so left alone it probes:
list the tables, describe one, describe the next. `psqlx catalog` answers in one
call instead.

```sh
psqlx catalog prod                     # index: every table, its keys, what they point at
psqlx catalog prod claims injuries     # full detail: columns, enum values, keys, indexes
psqlx catalog prod --search quantum    # match on names, comments and enum values
psqlx catalog prod --schema public     # one schema
psqlx catalog prod --json              # everything, for a script
```

The schema is saved in `~/.psqlx/catalog/<conn>.json`, once per connection, so
every repository and session on the machine shares it. It holds structure only:
no rows are read. Column defaults, check constraints and comments are part of
the structure and are saved as written.

**There is no expiry time.** Each use hashes the transaction ids (`xmin`) on the
rows of Postgres's own system catalogs. Every DDL statement writes new row
versions there, so any migration changes the hash and the catalog is rebuilt;
inserts, updates, `ANALYZE` and `VACUUM` do not touch it. The check takes a few
milliseconds and needs no extension, trigger or extra privilege. `TRUNCATE` and
`GRANT` can cause a rebuild that was not needed, which costs one more query.

If the database cannot be reached, the saved copy is printed with a warning
that it may be out of date.

A query that fails on an unknown table or column uses the catalog too, so the
agent can correct it without looking anything up:

```
psqlx: ERROR: column "nickname" does not exist
CATALOG: the real columns are:
  public.pets(id, owner_id, nick)
```

## Wire it into your agent

Two steps. First, give the agent the brief:

```sh
psqlx guide >> CLAUDE.md
```

Or install it once for every repository, as a Claude Code skill:

```sh
mkdir -p ~/.claude/skills/psqlx && psqlx guide --skill > ~/.claude/skills/psqlx/SKILL.md
```

Second, stop it reading the config directory, so it cannot pull credentials out
of the keychain or the config file by going around the CLI. In Claude Code's
`~/.claude/settings.json`:

```json
{
  "permissions": {
    "allow": ["Bash(psqlx query:*)", "Bash(psqlx catalog:*)", "Bash(psqlx tables:*)", "Bash(psqlx describe:*)"],
    "deny": ["Read(~/.psqlx/**)", "Bash(psqlx conn:*)", "Bash(psqlx policy:*)"]
  }
}
```

That allowlist lets the agent read the database without prompting, while
`conn` and `policy` — the subcommands that could add a connection or widen a
policy — stay yours.

## Output formats

`--format table` is the default and is meant for reading. `--format json` is the
one to parse.

One gotcha worth knowing: in `table` output a SQL `NULL` prints as the literal
text `NULL`, which is indistinguishable from a string whose value is `'NULL'`.
JSON renders the first as `null` and the second as `"NULL"`, so use JSON when
that distinction matters. Table output also flattens embedded newlines to `\n`
to keep the grid aligned; JSON and CSV preserve them.

Every format reports truncation when `max_rows` clipped the result, so a capped
result never looks like a complete one.

## Read-only by default

Three independent layers have to be defeated for a write to land. The first is
the only one that produces nice error messages; the third is the one to actually
rely on.

**1. The parser.** psqlx tokenizes the SQL properly — dollar quotes, `E''`
strings, nested block comments and quoted identifiers all lex correctly — then
requires the statement verb to be one of `SELECT WITH TABLE VALUES SHOW EXPLAIN`.
It also rejects `INSERT/UPDATE/DELETE/MERGE/INTO` appearing anywhere (which is
how data-modifying CTEs and `SELECT ... FOR UPDATE` get caught), a list of
escape-hatch functions (`pg_read_file`, `dblink`, `pg_sleep`, `lo_export`,
`set_config`, …), and the credential catalogs (`pg_authid`, `pg_shadow`).

Because it is a real lexer rather than a substring match, `select 'delete from
users'`, `select deleted_at from update_log` and `select "insert" from t` are all
allowed — the write keywords there are strings and identifiers, not verbs.

Multiple statements are split and each one checked, so `select 1; drop table
users` is rejected.

Transaction control is blocked for the same reason: `COMMIT` in the middle of a
script would close the read-only transaction psqlx opened and leave the rest
running in autocommit read-write mode. Because the check is an allowlist rather
than a list of banned words, every spelling is covered — `COMMIT`, `END`,
`ABORT`, `BEGIN`, `START TRANSACTION`, `SAVEPOINT`, `SET SESSION CHARACTERISTICS`
— so `select 1; commit; insert into ...` never reaches the server at all.

**2. The transaction.** Everything runs inside `BEGIN TRANSACTION READ ONLY` and
is rolled back on every exit path. Postgres refuses writes in that transaction
itself, so anything the parser misses still fails. `select nextval('seq')` is a
good example: the parser lets it through, Postgres does not.

The session is pinned too: psqlx issues `SET SESSION
default_transaction_read_only = on` right after connecting, so even an implicit
transaction outside our explicit one is read-only. Undoing that needs `SET` or
`set_config()`, both of which layer 1 blocks.

Each transaction also sets `statement_timeout`, `lock_timeout` and
`idle_in_transaction_session_timeout`, so a runaway query cannot pin your primary.

**3. The database role.** This is the real boundary. Point the connection at a
role that only has `SELECT`:

```sql
CREATE ROLE readonly_bot LOGIN PASSWORD 'change-me';
GRANT CONNECT ON DATABASE app TO readonly_bot;
GRANT USAGE ON SCHEMA public TO readonly_bot;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO readonly_bot;
ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT SELECT ON TABLES TO readonly_bot;
ALTER ROLE readonly_bot SET default_transaction_read_only = on;
```

## Policies

```sh
psqlx policy show prod
psqlx policy set prod --max-rows 500 --statement-timeout 10s
psqlx policy set prod --deny-table users --deny-table api_keys
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `mode` | `read-only` | `read-only`, `read-write`, or `unrestricted` |
| `max_rows` | `1000` | Row cap per statement, applied as a server-side `LIMIT`. 0 = unlimited |
| `statement_timeout` | `30s` | Per-statement timeout |
| `lock_timeout` | `5s` | How long to wait on a lock before giving up |
| `max_statements` | `20` | Statements allowed in one `query` call |
| `deny_tables` | — | Reject any query referencing these identifiers |
| `allow_write_tables` | — | In read-write mode, restrict writes to these tables |

### Write modes

`read-write` additionally allows `INSERT/UPDATE/DELETE/MERGE` but never DDL.
Even then, **writes roll back unless the caller passes `--commit`** — so an agent
can dry-run a mutation and show you the row count before anything is durable.

```sh
psqlx policy set staging --mode read-write --allow-write-table staging_events
psqlx query staging "delete from staging_events where id = 1"   # rolled back
psqlx query staging --commit "delete from staging_events where id = 1"
```

`unrestricted` turns off the parser checks entirely. It exists so you are not
forced to keep a second tool around; do not point an agent at it.

## Audit log

Every attempt is appended to `~/.psqlx/audit.log` as JSON lines, including the
rejected ones — those are the interesting half.

```sh
psqlx audit -n 50
psqlx audit -n 200 | jq 'select(.verdict == "denied")'
```

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Connection failure, SQL error, or bad usage |
| 3 | The policy rejected the statement |

Agents can branch on 3 to tell "you're not allowed to do that" apart from "your
SQL was wrong".

## Command reference

**Connections** (`conn` is an alias for `connection`):

| Command | What it does |
| --- | --- |
| `psqlx conn add [name]` | Add a connection, prompting for anything not passed as a flag |
| `psqlx conn list` | List connections and their policies. Never prints secrets |
| `psqlx conn show <name>` | Full settings for one connection |
| `psqlx conn edit <name> --host … --port … --db … --user … --sslmode …` | Change fields |
| `psqlx conn set-password <name>` | Store or replace the keychain password |
| `psqlx conn test <name>` | Connect and report server, user, and whether the session is read-only |
| `psqlx conn default <name>` | Set the connection used when none is named |
| `psqlx conn rm <name>` | Remove the connection and delete its stored password |

**Queries:**

| Flag | Meaning |
| --- | --- |
| `-f, --file <FILE>` | Read SQL from a file, or `-` for stdin |
| `--format <FORMAT>` | `table` (default), `json`, `csv`, `markdown` |
| `--max-rows <N>` | Override the policy row cap for this call. 0 = no cap |
| `--timeout <DURATION>` | Override the statement timeout, e.g. `5s`, `500ms`, `2m` |
| `--commit` | Keep the changes. Refused on read-only connections |

**Tunnels:** `psqlx tunnel test <connection>` opens the tunnel once
interactively, so a host key, key passphrase or expired AWS session is dealt with
before an agent hits it. Nothing is left running afterwards.
`psqlx tunnel instances [name]` lists the EC2 instances Session Manager can
reach, with `--aws-profile` / `--aws-region`.

`psqlx conn set-ssh <connection>` takes `--host`, `--user`, `--ssh-port`,
`--identity-file`, `--ssh-option`, `--forward`, and `--none` to remove the
tunnel. `psqlx conn set-ssm <connection>` takes `--target`, `--aws-profile`,
`--aws-region`, `--no-aws-profile`, `--no-aws-region`, and `--none`. A connection
has one or the other, never both.

| Command | What it does |
| --- | --- |
| `psqlx tunnel test <conn>` | Open the tunnel once, interactively, and close it |
| `psqlx tunnel instances [name]` | EC2 instances Session Manager can reach |
| `psqlx tunnel status` | Shared tunnels that are up, with idle and expiry |
| `psqlx tunnel open <conn>` | Start a shared tunnel now |
| `psqlx tunnel close <conn> \| --all` | Take shared tunnels down now |

Sharing is on by default with a 120s idle timeout. Change it per connection
with `psqlx conn edit <conn> --reuse 10m`, or turn it off with
`--reuse off` (also accepted by `psqlx conn add`).

**Policies:** `psqlx policy show [connection]`, and `psqlx policy set <connection>`
with `--mode`, `--max-rows`, `--statement-timeout`, `--lock-timeout`,
`--max-statements`, `--deny-table`, `--clear-deny-tables`, `--allow-write-table`,
`--clear-allow-write-tables`.

## Files

```
~/.psqlx/config.toml    connections and policies, mode 0600, never any secrets
~/.psqlx/audit.log      JSONL query log, mode 0600
~/.psqlx/run/           tunnel sockets and shared-tunnel state, mode 0700
~/.psqlx/ssm-cache.json name → EC2 instance id, 6h TTL. Safe to delete
```

While a shared tunnel is up, `~/.psqlx/run/` also holds its bookkeeping:
`<conn>.lease.json` (the published endpoint), `<conn>.inuse` and `<conn>.lock`
(the two `flock` files), `<conn>.used` (an empty file whose mtime is the idle
clock) and `<conn>.log` (the keeper's own output, where a failed `ssh` or `aws`
explains itself). All mode 0600, all removed when the tunnel goes.

The config is plain TOML and safe to read, review, and check into a dotfiles
repo — there is nowhere for a secret to hide in it:

```toml
default_connection = "prod"

[connections.prod]
host = "127.0.0.1"
port = 15432
database = "app"
user = "readonly_bot"
sslmode = "disable"
connect_timeout = "10s"

[connections.prod.password]
source = "keyring"

[connections.prod.ssh]
host = "my-bastion"       # alias from ~/.ssh/config
forward = "socket"        # unix socket; no TCP port ever exists

# ...or Session Manager instead of ssh (one or the other, never both):
# [connections.prod.ssm]
# target = "insurance-prod"   # Name tag, or an i-… instance id
# profile = "lawdify"         # optional; omit to use ambient credentials
# region = "ap-southeast-5"   # optional; omit to use AWS_REGION / aws config

# Idle timeout for the shared tunnel. Absent means the default, 120s; "off"
# gives every query its own tunnel. Applies to whichever tunnel is above.
# reuse = "off"

[connections.prod.policy]
mode = "read-only"
max_rows = 1000
statement_timeout = "30s"
lock_timeout = "5s"
max_statements = 20
```

Passwords live in the system credential store under service `psqlx`, account
`<connection name>` — the macOS keychain, or Secret Service (gnome-keyring,
KWallet) on Linux. Alternatives if you'd rather not use it:

```sh
psqlx conn add prod ... --password-env PGPASSWORD_PROD
psqlx conn add prod ... --password-command 'op read op://vault/db/password'
```

Set `PSQLX_HOME` to move the config directory, and `PSQLX_CONNECTION` to pick a
default connection per-shell.

## What this does and does not protect against

**It does** keep credentials out of the agent's context window, make destructive
statements impossible on a read-only connection, cap runaway queries, and leave
you an audit trail.

**It does not** stop a genuinely adversarial process running as your user. On
macOS the keychain is not a boundary between processes of the same user — this
works, with no prompt:

```sh
$ security find-generic-password -s psqlx -a prod -w
```

Nor is `~/.ssh/`: a process that can read your key can open its own tunnel. Nor
are your AWS credentials — anything that can read `~/.aws/` can start its own
Session Manager forward. psqlx is a guardrail, not a sandbox boundary.

If that is your threat model, the answer is a read-only Postgres role (layer 3
above), so the credentials the agent can reach are not worth stealing. A real
process boundary needs a separate unix user or a container — psqlx does not
attempt one.

Two things worth doing regardless:

- Give the agent a read-only role, not your superuser.
- Deny the agent read access to the config directory — see
  [Wire it into your agent](#wire-it-into-your-agent).

## Development

```sh
cargo test              # no database and no network required
cargo install --path .  # rebuild and update ~/.cargo/bin/psqlx
```

Every merge to `main` is released: CI runs the tests, builds the four binaries,
and publishes them under the next patch version. Do not push tags by hand. To
start a new minor version, set it in `Cargo.toml` (`0.2.0`) in the pull request.

`tests/shared_tunnel.rs` drives the real binary against a stub `ssh` on PATH,
because the failure mode for shared tunnels is a *process* left behind rather
than a wrong answer: it asserts that a keeper expires and cleans up, that a
borrower does not delete the forward's socket, that `kill -9` on a keeper leaves
no orphan, and that without `reuse` nothing outlives the command.

`tests/catalog.rs` needs a real Postgres, so it is skipped unless you ask for it:

```sh
PSQLX_TEST_PG=postgres://postgres@127.0.0.1:5432/scratch cargo test --test catalog -- --ignored
```

The rest of the suite covers the parts where a mistake would be quiet rather
than loud: the lexer (dollar quotes, `E''` escapes, nested block comments, quoted
identifiers, statement splitting), and the policy layer — both that it blocks
what it should, and that it does *not* block `select 'delete from users'`,
`select deleted_at from update_log`, or `select "insert" from t`. False
positives matter as much as false negatives here; a policy that rejects valid
reads gets turned off.

Layout:

| File | Responsibility |
| --- | --- |
| `sqlparse.rs` | Postgres lexer and statement splitter |
| `policy.rs` | Statement classification and the allow/deny rules |
| `exec.rs` | Connecting, the read-only transaction, row caps |
| `introspect.rs` | Catalog queries behind `tables` / `describe` / `schemas` |
| `catalog.rs` | The saved schema, its fingerprint, and hints for failed queries |
| `config.rs` | `config.toml` and policy types |
| `tunnel.rs` | Per-query SSH / Session Manager forwards and their teardown |
| `ssm.rs` | `aws ssm start-session`, instance-name resolution, AWS error hints |
| `lease.rs` | Shared-tunnel leases, the two `flock`s, and the idle clock |
| `secrets.rs` | Keychain, env var, and command password sources |
| `output.rs` | Table / JSON / CSV / markdown rendering |
| `audit.rs` | The JSONL audit log |
