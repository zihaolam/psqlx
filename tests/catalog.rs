//! The saved catalog against a real Postgres.
//!
//! The claim worth testing is that a schema change is always noticed and that
//! ordinary writes are not mistaken for one. That depends on how Postgres
//! versions its own system catalogs, so nothing short of a server can show it.
//!
//! Needs a scratch database it may create tables in:
//!
//!   PSQLX_TEST_PG=postgres://postgres@127.0.0.1:5432/scratch \
//!     cargo test --test catalog -- --ignored

use std::path::PathBuf;
use std::process::Command;
use tokio_postgres::{Client, Config, NoTls};

struct Env {
    home: PathBuf,
}

impl Env {
    fn run(&self, args: &[&str]) -> (String, String, bool) {
        let out = Command::new(env!("CARGO_BIN_EXE_psqlx"))
            .args(args)
            .env("PSQLX_HOME", &self.home)
            .env_remove("PSQLX_CONNECTION")
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        (
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
            out.status.success(),
        )
    }

    fn rebuilt(&self) -> bool {
        let (_, err, ok) = self.run(&["catalog", "t"]);
        assert!(ok, "{err}");
        match (err.contains("read from the database"), err.contains("schema unchanged")) {
            (true, false) => true,
            (false, true) => false,
            _ => panic!("unexpected status: {err}"),
        }
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.home);
    }
}

async fn setup() -> (Env, Client) {
    let url = std::env::var("PSQLX_TEST_PG").expect("PSQLX_TEST_PG");
    let cfg: Config = url.parse().unwrap();
    let (db, conn) = cfg.connect(NoTls).await.unwrap();
    tokio::spawn(conn);
    db.batch_execute(
        "DROP SCHEMA IF EXISTS psqlx_t CASCADE;
         CREATE SCHEMA psqlx_t;
         CREATE TYPE psqlx_t.mood AS ENUM ('sad', 'ok');
         CREATE TABLE psqlx_t.people (id int PRIMARY KEY, mood psqlx_t.mood NOT NULL);
         CREATE TABLE psqlx_t.pets (
           id int PRIMARY KEY,
           owner_id int REFERENCES psqlx_t.people (id),
           nick text UNIQUE,
           moods psqlx_t.mood[]);",
    )
    .await
    .unwrap();

    let env = Env {
        home: std::env::temp_dir().join(format!("psqlx-cat-{}", std::process::id())),
    };
    let host = match &cfg.get_hosts()[0] {
        tokio_postgres::config::Host::Tcp(h) => h.clone(),
        tokio_postgres::config::Host::Unix(p) => p.display().to_string(),
    };
    let port = cfg.get_ports().first().copied().unwrap_or(5432).to_string();
    let (_, err, ok) = env.run(&[
        "conn", "add", "t", "--host", &host, "--port", &port,
        "--db", cfg.get_dbname().unwrap(), "--user", cfg.get_user().unwrap(),
        "--sslmode", "disable", "--no-password", "--no-ssh", "--no-test",
    ]);
    assert!(ok, "{err}");
    (env, db)
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a scratch Postgres in PSQLX_TEST_PG"]
async fn the_catalog_follows_the_live_schema() {
    let (env, db) = setup().await;
    assert!(env.rebuilt(), "the first use builds it");
    assert!(!env.rebuilt(), "the second use reads the saved copy");

    for change in [
        "ALTER TABLE psqlx_t.pets ADD COLUMN age int",
        "ALTER TABLE psqlx_t.pets RENAME COLUMN age TO years",
        "ALTER TABLE psqlx_t.pets ALTER COLUMN years TYPE bigint",
        "ALTER TABLE psqlx_t.pets ALTER COLUMN years SET DEFAULT 1",
        "ALTER TABLE psqlx_t.pets ALTER COLUMN years SET DEFAULT 2",
        "ALTER TABLE psqlx_t.pets ALTER COLUMN years DROP DEFAULT",
        "ALTER TABLE psqlx_t.pets ALTER COLUMN years SET NOT NULL",
        "ALTER TABLE psqlx_t.pets ADD CONSTRAINT young CHECK (years < 99)",
        "ALTER TABLE psqlx_t.pets DROP CONSTRAINT young",
        "CREATE INDEX pets_years ON psqlx_t.pets (years)",
        "ALTER INDEX psqlx_t.pets_years RENAME TO pets_y",
        "DROP INDEX psqlx_t.pets_y",
        "COMMENT ON COLUMN psqlx_t.pets.nick IS 'what it answers to'",
        "COMMENT ON COLUMN psqlx_t.pets.nick IS NULL",
        "ALTER TYPE psqlx_t.mood ADD VALUE 'happy'",
        "ALTER TYPE psqlx_t.mood RENAME TO feeling",
        "ALTER TYPE psqlx_t.feeling RENAME TO mood",
        "CREATE VIEW psqlx_t.v AS SELECT id FROM psqlx_t.pets",
        "CREATE OR REPLACE VIEW psqlx_t.v AS SELECT id, nick FROM psqlx_t.pets",
        "DROP VIEW psqlx_t.v",
        "ALTER TABLE psqlx_t.pets DROP COLUMN years",
        "ALTER SCHEMA psqlx_t RENAME TO psqlx_u",
        "ALTER SCHEMA psqlx_u RENAME TO psqlx_t",
    ] {
        db.batch_execute(change).await.unwrap();
        assert!(env.rebuilt(), "not noticed: {change}");
        assert!(!env.rebuilt(), "not settled after: {change}");
    }

    for noise in [
        "INSERT INTO psqlx_t.people SELECT g, 'ok' FROM generate_series(1, 5000) g",
        "UPDATE psqlx_t.people SET mood = 'sad'",
        "DELETE FROM psqlx_t.people WHERE id > 10",
        "ANALYZE psqlx_t.people",
        "VACUUM psqlx_t.people",
        "VACUUM (FREEZE) psqlx_t.people",
        "CREATE TEMP TABLE scratch (a int)",
    ] {
        db.batch_execute(noise).await.unwrap();
        assert!(!env.rebuilt(), "mistaken for a schema change: {noise}");
    }

    // The contents, not only the invalidation.
    let (out, err, ok) = env.run(&["catalog", "t", "psqlx_t.pets", "psqlx_t.people"]);
    assert!(ok, "{err}");
    for line in [
        "  owner_id integer\n",
        "  moods psqlx_t.mood[] {sad | ok | happy}\n",
        "  foreign key: owner_id -> psqlx_t.people(id)\n",
        "  constraint: UNIQUE (nick)\n",
        "  referenced by: psqlx_t.pets(owner_id)\n",
    ] {
        assert!(out.contains(line), "missing {line:?} in:\n{out}");
    }
    assert!(!out.contains("index:"), "constraint indexes are repeats:\n{out}");

    // A failed query is told what does exist.
    let (_, err, ok) = env.run(&["query", "t", "select nickname from psqlx_t.pets"]);
    assert!(!ok);
    assert!(err.contains("psqlx_t.pets(id, owner_id, nick, moods)"), "{err}");
    let (_, err, ok) = env.run(&["query", "t", "select 1 from pets"]);
    assert!(!ok);
    assert!(err.contains("did you mean psqlx_t.pets?"), "{err}");

    // Pointed at a dead port: a different target, so the saved copy of the old
    // database must not be offered.
    env.run(&["conn", "edit", "t", "--port", "1"]);
    let (out, _, ok) = env.run(&["catalog", "t"]);
    assert!(!ok && out.is_empty(), "served another database's catalog:\n{out}");

    let saved = env.home.join("catalog/t.json");
    assert!(saved.exists());
    env.run(&["conn", "rm", "t"]);
    assert!(!saved.exists(), "conn rm should delete the catalog");

    db.batch_execute("DROP SCHEMA psqlx_t CASCADE").await.unwrap();
}
