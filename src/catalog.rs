//! The schema catalog: what is in the database, remembered between runs.
//!
//! An agent starts every session knowing nothing about the schema, and used to
//! rediscover it one `describe` at a time. `psqlx catalog` answers in one call,
//! from `~/.psqlx/catalog/<conn>.json`.
//!
//! There is no TTL. Postgres has no schema version number, but every DDL
//! statement writes new row versions into the system catalogs, and each row
//! version carries the transaction id that wrote it (`xmin`). A hash over those
//! is a schema version in all but name: a migration changes it, while INSERT,
//! ANALYZE and VACUUM do not. It costs a few milliseconds, so it is checked on
//! every use. It can err towards an unnecessary rebuild (TRUNCATE and GRANT
//! also rewrite a `pg_class` row), never towards a stale answer.
//!
//! Only structure is stored. No table's rows are ever read.

use crate::config::{Connection, Policy, ensure_base_dir};
use crate::{introspect, lease};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::PathBuf;
use tokio_postgres::Client;

/// Bump when `Catalog` or `TABLES_SQL` changes, so an upgraded psqlx does not
/// serve a file that an older one wrote.
const FORMAT: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Catalog {
    format: u32,
    /// Which database this describes. A connection edited to point elsewhere
    /// must not be answered from the old database's catalog.
    target: String,
    fingerprint: String,
    pub built_at: String,
    pub tables: Vec<Table>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Table {
    pub schema: String,
    pub name: String,
    pub kind: String,
    pub comment: Option<String>,
    pub columns: Vec<Column>,
    pub primary_key: Vec<String>,
    pub foreign_keys: Vec<ForeignKey>,
    /// Unique, check and exclusion constraints, as Postgres prints them.
    pub constraints: Vec<String>,
    /// Indexes that do not back a constraint.
    pub indexes: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Column {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    pub not_null: bool,
    pub default: Option<String>,
    pub comment: Option<String>,
    /// Labels, when the type is an enum or an array of one.
    pub enum_values: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ForeignKey {
    pub columns: Vec<String>,
    pub schema: String,
    pub table: String,
    pub ref_columns: Vec<String>,
}

// ---------------------------------------------------------------------------
// Reading it from Postgres
// ---------------------------------------------------------------------------

/// The relations the catalog covers. Partitions are left out: they repeat their
/// parent, and a job that adds one a day would otherwise force a daily rebuild.
macro_rules! rels {
    () => {
        r#"
rels AS (
  SELECT c.oid, c.xmin, c.relname, c.relkind, n.nspname
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relkind IN ('r', 'p', 'v', 'm', 'f')
    AND NOT c.relispartition
    AND n.nspname NOT IN ('pg_catalog', 'information_schema')
    AND n.nspname !~ '^pg_(toast|temp)'
)"#
    };
}

/// Must cover every system catalog that `TABLES_SQL` reads.
const FINGERPRINT_SQL: &str = concat!(
    "WITH ",
    rels!(),
    r#", versions(kind, id, x) AS (
  SELECT 'schema', oid::text, xmin::text FROM pg_namespace
    WHERE nspname !~ '^pg_(toast|temp)'
  UNION ALL SELECT 'rel', oid::text, xmin::text FROM rels
  UNION ALL SELECT 'column', a.attrelid || '.' || a.attnum, a.xmin::text
    FROM pg_attribute a JOIN rels ON rels.oid = a.attrelid WHERE a.attnum > 0
  UNION ALL SELECT 'default', d.oid::text, d.xmin::text
    FROM pg_attrdef d JOIN rels ON rels.oid = d.adrelid
  UNION ALL SELECT 'constraint', k.oid::text, k.xmin::text
    FROM pg_constraint k JOIN rels ON rels.oid = k.conrelid
  UNION ALL SELECT 'index', i.indexrelid::text, i.xmin::text || '/' || c.xmin::text
    FROM pg_index i JOIN rels ON rels.oid = i.indrelid JOIN pg_class c ON c.oid = i.indexrelid
  UNION ALL SELECT 'enum', oid::text, xmin::text FROM pg_enum
  UNION ALL SELECT 'type', oid::text, xmin::text FROM pg_type
    WHERE typtype IN ('e', 'd')
  UNION ALL SELECT 'comment', p.objoid || '.' || p.objsubid, p.xmin::text
    FROM pg_description p JOIN rels ON rels.oid = p.objoid
    WHERE p.classoid = 'pg_class'::regclass
)
SELECT md5(string_agg(kind || id || ':' || x, ',' ORDER BY kind, id)) FROM versions"#
);

/// One JSON object per relation, in the shape of `Table`.
const TABLES_SQL: &str = concat!(
    "WITH ",
    rels!(),
    r#"
SELECT json_build_object(
  'schema', r.nspname,
  'name', r.relname,
  'kind', CASE r.relkind
            WHEN 'r' THEN 'table'
            WHEN 'p' THEN 'partitioned table'
            WHEN 'v' THEN 'view'
            WHEN 'm' THEN 'materialized view'
            WHEN 'f' THEN 'foreign table'
          END,
  'comment', obj_description(r.oid, 'pg_class'),
  'columns', COALESCE((
    SELECT json_agg(json_build_object(
      'name', a.attname,
      'type', format_type(a.atttypid, a.atttypmod),
      'not_null', a.attnotnull,
      'default', CASE
                   WHEN a.attidentity <> '' THEN 'identity'
                   WHEN a.attgenerated <> ''
                     THEN 'generated as ' || pg_get_expr(d.adbin, d.adrelid)
                   ELSE pg_get_expr(d.adbin, d.adrelid)
                 END,
      'comment', col_description(a.attrelid, a.attnum),
      'enum_values', (
        SELECT json_agg(e.enumlabel ORDER BY e.enumsortorder)
        FROM pg_enum e
        WHERE e.enumtypid = CASE WHEN t.typelem <> 0 THEN t.typelem ELSE t.oid END)
    ) ORDER BY a.attnum)
    FROM pg_attribute a
    JOIN pg_type t ON t.oid = a.atttypid
    LEFT JOIN pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
    WHERE a.attrelid = r.oid AND a.attnum > 0 AND NOT a.attisdropped
  ), '[]'::json),
  'primary_key', COALESCE((
    SELECT json_agg(a.attname ORDER BY k.ord)
    FROM pg_constraint c
    CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(num, ord)
    JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.num
    WHERE c.conrelid = r.oid AND c.contype = 'p'
  ), '[]'::json),
  'foreign_keys', COALESCE((
    SELECT json_agg(json_build_object(
      'columns', (
        SELECT json_agg(a.attname ORDER BY k.ord)
        FROM unnest(c.conkey) WITH ORDINALITY AS k(num, ord)
        JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.num),
      'schema', fn.nspname,
      'table', f.relname,
      'ref_columns', (
        SELECT json_agg(a.attname ORDER BY k.ord)
        FROM unnest(c.confkey) WITH ORDINALITY AS k(num, ord)
        JOIN pg_attribute a ON a.attrelid = c.confrelid AND a.attnum = k.num)
    ) ORDER BY c.conkey, c.conname)
    FROM pg_constraint c
    JOIN pg_class f ON f.oid = c.confrelid
    JOIN pg_namespace fn ON fn.oid = f.relnamespace
    WHERE c.conrelid = r.oid AND c.contype = 'f' AND NOT f.relispartition
  ), '[]'::json),
  'constraints', COALESCE((
    SELECT json_agg(pg_get_constraintdef(c.oid) ORDER BY c.contype, c.conname)
    FROM pg_constraint c
    WHERE c.conrelid = r.oid AND c.contype IN ('u', 'c', 'x')
  ), '[]'::json),
  'indexes', COALESCE((
    SELECT json_agg(pg_get_indexdef(i.indexrelid) ORDER BY i.indexrelid::regclass::text)
    FROM pg_index i
    WHERE i.indrelid = r.oid
      AND NOT EXISTS (SELECT 1 FROM pg_constraint c
                      WHERE c.conindid = i.indexrelid AND c.contype IN ('p', 'u', 'x'))
  ), '[]'::json)
)::text
FROM rels r
ORDER BY r.nspname, r.relname"#
);

/// How the catalog that was returned relates to the live database.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Freshness {
    /// The saved copy matched the live fingerprint.
    Verified,
    /// Read from the database just now.
    Rebuilt,
}

/// The catalog for this connection, rebuilt if the schema moved on.
pub async fn load(
    client: &Client,
    policy: &Policy,
    name: &str,
    conn: &Connection,
    refresh: bool,
) -> Result<(Catalog, Freshness)> {
    introspect::begin_read_only(client, policy).await?;
    let result = load_in_transaction(client, name, conn, refresh).await;
    let _ = client.simple_query("ROLLBACK").await;
    result
}

async fn load_in_transaction(
    client: &Client,
    name: &str,
    conn: &Connection,
    refresh: bool,
) -> Result<(Catalog, Freshness)> {
    // Before the tables, never after: if a migration lands between the two
    // reads, the saved fingerprint is the old one and the next use rebuilds.
    let fingerprint = one_column(client, FINGERPRINT_SQL)
        .await
        .context("fingerprinting the schema")?
        .pop()
        .unwrap_or_default();

    if !refresh {
        if let Some(saved) = read(name, conn).filter(|c| c.fingerprint == fingerprint) {
            return Ok((saved, Freshness::Verified));
        }
    }

    let tables = one_column(client, TABLES_SQL)
        .await
        .context("reading the schema")?
        .iter()
        .map(|t| serde_json::from_str(t).context("decoding the schema"))
        .collect::<Result<Vec<Table>>>()?;
    let catalog = Catalog {
        format: FORMAT,
        target: target(conn),
        fingerprint,
        built_at: chrono::Local::now().to_rfc3339(),
        tables,
    };
    // The answer is good even if it could not be saved for next time.
    if let Err(e) = write(name, &catalog) {
        eprintln!("psqlx: warning: could not save the catalog: {e:#}");
    }
    Ok((catalog, Freshness::Rebuilt))
}

async fn one_column(client: &Client, sql: &str) -> Result<Vec<String>> {
    let sets = introspect::collect(client, sql, &[], "catalog").await?;
    Ok(sets
        .rows
        .into_iter()
        .filter_map(|mut r| r.pop().flatten())
        .collect())
}

// ---------------------------------------------------------------------------
// The file
// ---------------------------------------------------------------------------

fn target(conn: &Connection) -> String {
    format!("{}/{}", lease::fingerprint(conn), conn.database)
}

fn path(name: &str) -> Result<PathBuf> {
    let dir = ensure_base_dir()?.join("catalog");
    fs::create_dir_all(&dir).with_context(|| format!("creating {}", dir.display()))?;
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir.join(format!("{name}.json")))
}

/// The saved catalog, if there is one for this database. A file that cannot be
/// parsed counts as absent: it is a cache, so the fix is to rebuild it.
pub fn read(name: &str, conn: &Connection) -> Option<Catalog> {
    let text = fs::read_to_string(path(name).ok()?).ok()?;
    let c: Catalog = serde_json::from_str(&text).ok()?;
    (c.format == FORMAT && c.target == target(conn)).then_some(c)
}

fn write(name: &str, catalog: &Catalog) -> Result<()> {
    let p = path(name)?;
    // Two agents can rebuild at once; the pid keeps their temp files apart and
    // the rename means a reader never sees half a file.
    let tmp = p.with_extension(format!("json.{}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .with_context(|| format!("writing {}", tmp.display()))?;
    f.write_all(&serde_json::to_vec(catalog)?)?;
    drop(f);
    fs::rename(&tmp, &p).with_context(|| format!("installing {}", p.display()))
}

pub fn remove(name: &str) {
    if let Ok(p) = path(name) {
        let _ = fs::remove_file(p);
    }
}

// ---------------------------------------------------------------------------
// Finding things in it
// ---------------------------------------------------------------------------

impl Table {
    pub fn qualified(&self) -> String {
        format!("{}.{}", self.schema, self.name)
    }

    /// `claims`, or `tpbi_claims.claims`. Case-insensitive.
    fn is_named(&self, wanted: &str) -> bool {
        let wanted = wanted.replace('"', "").to_lowercase();
        wanted == self.name.to_lowercase() || wanted == self.qualified().to_lowercase()
    }

    /// `claims(id, status, …)` — enough to write a query with.
    fn columns_line(&self) -> String {
        let cols: Vec<&str> = self.columns.iter().map(|c| c.name.as_str()).collect();
        format!("{}({})", self.qualified(), cols.join(", "))
    }
}

impl Catalog {
    pub fn in_schema(&self, schema: Option<&str>) -> Result<Vec<&Table>> {
        let found: Vec<&Table> = self
            .tables
            .iter()
            .filter(|t| schema.is_none_or(|s| t.schema.eq_ignore_ascii_case(s)))
            .collect();
        if let (Some(s), true) = (schema, found.is_empty()) {
            let known: BTreeSet<&str> = self.tables.iter().map(|t| t.schema.as_str()).collect();
            let known: Vec<&str> = known.into_iter().collect();
            bail!("no tables in schema '{s}'; schemas: {}", known.join(", "));
        }
        Ok(found)
    }

    /// The named tables. A bare name that exists in several schemas gives all
    /// of them. An unknown name is an error, with the nearest real ones.
    pub fn named(&self, names: &[String]) -> Result<Vec<&Table>> {
        let mut found: Vec<&Table> = Vec::new();
        for name in names {
            let hits: Vec<&Table> = self.tables.iter().filter(|t| t.is_named(name)).collect();
            if hits.is_empty() {
                let near = self.nearest(name);
                if near.is_empty() {
                    bail!("no table '{name}'; try `psqlx catalog <conn> --search <word>`");
                }
                bail!("no table '{name}'; did you mean {}?", near.join(", "));
            }
            for t in hits {
                if !found.iter().any(|f| std::ptr::eq(*f, t)) {
                    found.push(t);
                }
            }
        }
        Ok(found)
    }

    /// Real tables whose name is close to `wanted`, best first.
    fn nearest(&self, wanted: &str) -> Vec<String> {
        let wanted = wanted.replace('"', "").to_lowercase();
        let bare = wanted.rsplit('.').next().unwrap_or_default();
        let mut scored: Vec<(usize, String)> = self
            .tables
            .iter()
            .filter_map(|t| {
                let name = t.name.to_lowercase();
                let distance = edit_distance(bare, &name);
                let close = distance <= bare.chars().count() / 3
                    || (bare.len() > 3 && (name.contains(bare) || bare.contains(&name)));
                close.then(|| (distance, t.qualified()))
            })
            .collect();
        scored.sort();
        scored.into_iter().take(5).map(|(_, n)| n).collect()
    }

    /// What a query that failed on an unknown name should have known.
    pub fn hint_for(&self, error: &str, identifiers: &[String]) -> Option<String> {
        if let Some(missing) = missing_relation(error) {
            let near = self.nearest(missing);
            return (!near.is_empty()).then(|| format!("did you mean {}?", near.join(", ")));
        }
        // An unknown column: show the real columns of every table the query
        // touches, which is what the agent would go and look up next.
        let mentioned: BTreeSet<&str> =
            identifiers.iter().flat_map(|i| i.split('.')).collect();
        let lines: Vec<String> = self
            .tables
            .iter()
            .filter(|t| mentioned.contains(t.name.to_lowercase().as_str()))
            .take(6)
            .map(|t| format!("  {}", t.columns_line()))
            .collect();
        (!lines.is_empty()).then(|| format!("the real columns are:\n{}", lines.join("\n")))
    }
}

/// `relation "x" does not exist` → `x`.
fn missing_relation(error: &str) -> Option<&str> {
    let rest = error.split_once("relation \"")?.1;
    let (name, tail) = rest.split_once('"')?;
    // `column "x" of relation "t" does not exist` is about the column.
    (tail.starts_with(" does not exist") && !error.contains("column \"")).then_some(name)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let b: Vec<char> = b.chars().collect();
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.chars().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitute = diagonal + usize::from(ca != *cb);
            diagonal = row[j + 1];
            row[j + 1] = substitute.min(diagonal + 1).min(row[j] + 1);
        }
    }
    row[b.len()]
}

// ---------------------------------------------------------------------------
// Printing it
// ---------------------------------------------------------------------------

/// One line per table: its keys, and how many other columns it has. Small
/// enough for an agent to read whole at the start of a session.
pub fn render_index(tables: &[&Table]) -> String {
    let mut out = String::new();
    let mut schema = None;
    for t in tables {
        if schema != Some(&t.schema) {
            if schema.is_some() {
                out.push('\n');
            }
            let _ = writeln!(out, "[{}]", t.schema);
            schema = Some(&t.schema);
        }
        let mut parts = Vec::new();
        if !t.primary_key.is_empty() {
            parts.push(format!("pk {}", t.primary_key.join("+")));
        }
        for fk in &t.foreign_keys {
            parts.push(format!("{} -> {}", fk.columns.join("+"), fk_target(t, fk)));
        }
        let keyed: BTreeSet<&String> = t
            .primary_key
            .iter()
            .chain(t.foreign_keys.iter().flat_map(|f| &f.columns))
            .collect();
        let others = t.columns.len().saturating_sub(keyed.len());
        if others > 0 {
            parts.push(format!("+{others} cols"));
        }
        let kind = match t.kind.as_str() {
            "table" => String::new(),
            other => format!(" <{other}>"),
        };
        let _ = write!(out, "{}{kind}: {}", t.name, parts.join(", "));
        if let Some(c) = &t.comment {
            let _ = write!(out, " -- {}", one_line(c));
        }
        out.push('\n');
    }
    out
}

/// The schema is dropped when it is the table's own.
fn fk_target(from: &Table, fk: &ForeignKey) -> String {
    if fk.schema == from.schema {
        fk.table.clone()
    } else {
        format!("{}.{}", fk.schema, fk.table)
    }
}

pub fn render_details(catalog: &Catalog, tables: &[&Table]) -> String {
    let mut out = String::new();
    for (i, t) in tables.iter().enumerate() {
        if i > 0 {
            out.push('\n');
        }
        let _ = write!(out, "{} ({})", t.qualified(), t.kind);
        if let Some(c) = &t.comment {
            let _ = write!(out, " -- {}", one_line(c));
        }
        out.push('\n');
        for c in &t.columns {
            let _ = write!(out, "  {} {}", c.name, c.ty);
            if c.not_null {
                out.push_str(" not null");
            }
            if let Some(d) = &c.default {
                let _ = write!(out, " default {}", one_line(d));
            }
            if let Some(v) = &c.enum_values {
                let _ = write!(out, " {{{}}}", v.join(" | "));
            }
            if let Some(d) = &c.comment {
                let _ = write!(out, " -- {}", one_line(d));
            }
            out.push('\n');
        }
        if !t.primary_key.is_empty() {
            let _ = writeln!(out, "  primary key: {}", t.primary_key.join(", "));
        }
        for fk in &t.foreign_keys {
            let _ = writeln!(
                out,
                "  foreign key: {} -> {}.{}({})",
                fk.columns.join(", "),
                fk.schema,
                fk.table,
                fk.ref_columns.join(", ")
            );
        }
        let referrers: Vec<String> = catalog
            .tables
            .iter()
            .flat_map(|o| o.foreign_keys.iter().map(move |fk| (o, fk)))
            .filter(|(_, fk)| fk.schema == t.schema && fk.table == t.name)
            .map(|(o, fk)| format!("{}({})", o.qualified(), fk.columns.join(", ")))
            .collect();
        if !referrers.is_empty() {
            let _ = writeln!(out, "  referenced by: {}", referrers.join(", "));
        }
        for c in &t.constraints {
            let _ = writeln!(out, "  constraint: {}", one_line(c));
        }
        for ix in &t.indexes {
            let _ = writeln!(out, "  index: {}", one_line(ix));
        }
    }
    out
}

/// Tables and columns whose name, comment or enum labels contain `needle`.
pub fn render_search(tables: &[&Table], needle: &str) -> String {
    let needle = needle.trim().to_lowercase();
    let hit = |s: &str| s.to_lowercase().contains(&needle);
    let mut out = String::new();
    for t in tables {
        let table_hit = hit(&t.name) || t.comment.as_deref().is_some_and(hit);
        let cols: Vec<String> = t
            .columns
            .iter()
            .filter(|c| {
                hit(&c.name)
                    || c.comment.as_deref().is_some_and(hit)
                    || c.enum_values.iter().flatten().any(|v| hit(v))
            })
            .map(|c| format!("{} {}", c.name, c.ty))
            .collect();
        if !table_hit && cols.is_empty() {
            continue;
        }
        out.push_str(&t.qualified());
        if !cols.is_empty() {
            let _ = write!(out, ": {}", cols.join(", "));
        }
        out.push('\n');
    }
    out
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table(schema: &str, name: &str, cols: &[&str]) -> Table {
        Table {
            schema: schema.into(),
            name: name.into(),
            kind: "table".into(),
            comment: None,
            columns: cols
                .iter()
                .map(|c| Column {
                    name: c.to_string(),
                    ty: "text".into(),
                    not_null: false,
                    default: None,
                    comment: None,
                    enum_values: None,
                })
                .collect(),
            primary_key: vec!["id".into()],
            foreign_keys: vec![],
            constraints: vec![],
            indexes: vec![],
        }
    }

    fn catalog() -> Catalog {
        let mut injuries = table("app", "injuries", &["id", "claim_id", "tenant_id", "severity"]);
        injuries.foreign_keys = vec![
            ForeignKey {
                columns: vec!["claim_id".into()],
                schema: "app".into(),
                table: "claims".into(),
                ref_columns: vec!["id".into()],
            },
            ForeignKey {
                columns: vec!["tenant_id".into()],
                schema: "auth".into(),
                table: "tenants".into(),
                ref_columns: vec!["id".into()],
            },
        ];
        injuries.columns[3].enum_values = Some(vec!["minor".into(), "serious".into()]);
        Catalog {
            format: FORMAT,
            target: String::new(),
            fingerprint: String::new(),
            built_at: String::new(),
            tables: vec![
                table("app", "claims", &["id", "status"]),
                injuries,
                table("auth", "tenants", &["id"]),
                table("old", "claims", &["id"]),
            ],
        }
    }

    fn all(c: &Catalog) -> Vec<&Table> {
        c.tables.iter().collect()
    }

    #[test]
    fn the_index_shows_keys_and_only_foreign_schemas() {
        let c = catalog();
        assert_eq!(
            render_index(&all(&c)),
            "[app]\n\
             claims: pk id, +1 cols\n\
             injuries: pk id, claim_id -> claims, tenant_id -> auth.tenants, +1 cols\n\
             \n[auth]\ntenants: pk id\n\
             \n[old]\nclaims: pk id\n"
        );
    }

    #[test]
    fn details_show_enum_values_and_who_points_here() {
        let c = catalog();
        let text = render_details(&c, &c.named(&["injuries".into(), "app.claims".into()]).unwrap());
        assert!(text.contains("severity text {minor | serious}"), "{text}");
        assert!(text.contains("referenced by: app.injuries(claim_id)"), "{text}");
    }

    #[test]
    fn a_bare_name_finds_every_schema_and_a_qualified_one_only_its_own() {
        let c = catalog();
        assert_eq!(c.named(&["claims".into()]).unwrap().len(), 2);
        assert_eq!(c.named(&["OLD.claims".into()]).unwrap().len(), 1);
        assert_eq!(c.named(&["claims".into(), "app.claims".into()]).unwrap().len(), 2);
    }

    #[test]
    fn an_unknown_table_names_the_nearest() {
        let c = catalog();
        let e = c.named(&["injurys".into()]).unwrap_err().to_string();
        assert!(e.contains("did you mean app.injuries?"), "{e}");
        let e = c.named(&["zzzz".into()]).unwrap_err().to_string();
        assert!(e.contains("--search"), "{e}");
    }

    #[test]
    fn a_missing_schema_prefix_is_hinted() {
        let hint = catalog().hint_for("ERROR: relation \"public.injuries\" does not exist", &[]);
        assert_eq!(hint.unwrap(), "did you mean app.injuries?");
    }

    #[test]
    fn an_unknown_column_shows_the_columns_of_the_tables_in_the_query() {
        let hint = catalog()
            .hint_for(
                "ERROR: column i.sev does not exist",
                &["select".into(), "app".into(), "injuries".into(), "i".into()],
            )
            .unwrap();
        assert!(hint.contains("app.injuries(id, claim_id, tenant_id, severity)"), "{hint}");
        assert!(!hint.contains("claims("), "{hint}");
    }

    #[test]
    fn an_unknown_column_of_a_relation_is_not_a_missing_relation() {
        assert_eq!(
            missing_relation("column \"x\" of relation \"claims\" does not exist"),
            None
        );
    }

    #[test]
    fn search_matches_names_and_enum_labels() {
        let c = catalog();
        assert_eq!(render_search(&all(&c), "SERIOUS"), "app.injuries: severity text\n");
        assert_eq!(render_search(&all(&c), "tenant"), "app.injuries: tenant_id text\nauth.tenants\n");
        assert_eq!(render_search(&all(&c), "nothing"), "");
    }

    #[test]
    fn edit_distances() {
        assert_eq!(edit_distance("kitten", "sitting"), 3);
        assert_eq!(edit_distance("", "abc"), 3);
        assert_eq!(edit_distance("same", "same"), 0);
    }
}
