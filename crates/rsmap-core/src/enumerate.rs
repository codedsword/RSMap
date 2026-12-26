//! High-level enumeration/extraction built on the [`extract`](crate::extract)
//! retrieval engine. Each requested item is expressed as a scalar SQL query (or
//! a count + per-row queries) and read back through the established
//! [`Retriever`](crate::extract::Retriever).

use crate::detect::DetectCtx;
use crate::extract::{self, Retriever};
use crate::model::{Dbms, DumpTable, EnumReport, InjectionPoint, TableColumns};
use anyhow::Result;
use futures::future;
use rsmap_payloads::dialect::split_row;

/// Hard cap on rows/entries read for any single list, to bound request volume.
const LIST_CAP: usize = 1000;

/// What the user asked to enumerate (mirrors the CLI flags).
#[derive(Debug, Default, Clone)]
pub struct EnumRequest {
    pub banner: bool,
    pub current_user: bool,
    pub current_db: bool,
    pub users: bool,
    pub dbs: bool,
    pub tables: bool,
    pub columns: bool,
    pub dump: bool,
    /// Target database for `--tables`/`--columns`/`--dump` (`-D`).
    pub db: Option<String>,
    /// Target table for `--columns`/`--dump` (`-T`).
    pub table: Option<String>,
    /// Restrict `--columns`/`--dump` to these columns (`-C`).
    pub cols: Option<Vec<String>>,
    /// A raw scalar SQL query to read (`--sql-query`).
    pub sql_query: Option<String>,
}

impl EnumRequest {
    /// True when nothing was requested.
    pub fn is_empty(&self) -> bool {
        !(self.banner
            || self.current_user
            || self.current_db
            || self.users
            || self.dbs
            || self.tables
            || self.columns
            || self.dump)
            && self.sql_query.is_none()
    }
}

/// Run the requested enumeration. Returns a report; `strategy`/`dbms` are unset
/// when no extraction strategy could be established.
pub async fn run(
    ctx: &DetectCtx,
    req: &EnumRequest,
    hint: Option<&InjectionPoint>,
) -> Result<EnumReport> {
    let mut report = EnumReport {
        url: ctx.target.base_url.to_string(),
        ..Default::default()
    };

    let Some(retriever) = extract::establish(ctx, hint).await? else {
        return Ok(report);
    };
    report.dbms = Some(retriever.dbms);
    report.strategy = Some(retriever.strategy().label().to_string());
    let d = *retriever.dialect();

    if req.banner {
        report.banner = retriever.retrieve_string(&d.banner()).await?;
    }
    if req.current_user {
        report.current_user = retriever.retrieve_string(&d.current_user()).await?;
    }
    if req.current_db {
        report.current_db = retriever.retrieve_string(&d.current_db()).await?;
    }
    if req.users {
        report.users = Some(retrieve_list(&retriever, &d.users_count(), |i| d.user_at(i)).await?);
    }
    if req.dbs {
        report.dbs = Some(retrieve_list(&retriever, &d.dbs_count(), |i| d.db_at(i)).await?);
    }

    // Determine the database to operate on for table/column/dump work.
    let db = resolve_db(&retriever, req, &mut report).await?;

    if req.tables {
        if let Some(db) = &db {
            let tables =
                retrieve_list(&retriever, &d.tables_count(db), |i| d.table_at(db, i)).await?;
            report.tables.push((db.clone(), tables));
        }
    }

    if (req.columns || req.dump) && db.is_some() && req.table.is_some() {
        let db = db.clone().unwrap();
        let table = req.table.clone().unwrap();
        let cols = resolve_columns(&retriever, req, &db, &table, &mut report).await?;

        if req.dump {
            report.dump = Some(dump_table(&retriever, &db, &table, &cols).await?);
        }
    }

    if let Some(q) = &req.sql_query {
        let scalar = d.as_scalar(q);
        let value = retriever.retrieve_string(&scalar).await?;
        report.sql_query = Some((q.clone(), value));
    }

    Ok(report)
}

/// Pick the database for table/column/dump operations: explicit `-D`, else the
/// current database (which is also recorded in the report).
async fn resolve_db(
    retriever: &Retriever<'_>,
    req: &EnumRequest,
    report: &mut EnumReport,
) -> Result<Option<String>> {
    if let Some(db) = &req.db {
        return Ok(Some(db.clone()));
    }
    if req.tables || req.columns || req.dump {
        let d = retriever.dialect();
        let cur = retriever.retrieve_string(&d.current_db()).await?;
        if report.current_db.is_none() {
            report.current_db = cur.clone();
        }
        return Ok(cur);
    }
    Ok(None)
}

/// Resolve the column list for a table: explicit `-C`, else enumerate columns
/// from `information_schema`. Always records them under `report.columns`.
async fn resolve_columns(
    retriever: &Retriever<'_>,
    req: &EnumRequest,
    db: &str,
    table: &str,
    report: &mut EnumReport,
) -> Result<Vec<String>> {
    let d = retriever.dialect();
    let count = retriever
        .retrieve_count(&d.columns_count(db, table))
        .await?;
    let n = count.min(LIST_CAP);
    // Every column's name/type is an independent read; fetch them concurrently
    // (bounded by the engine's own `--threads` semaphore, a no-op at its
    // default of 1) instead of one request at a time.
    let exprs: Vec<String> = (0..n).map(|i| d.column_at(db, table, i)).collect();
    let results = future::join_all(exprs.iter().map(|e| retriever.retrieve_string(e))).await;
    let mut typed: Vec<(String, String)> = Vec::new();
    for entry in results {
        if let Some(entry) = entry? {
            let (name, ty) = entry.split_once(' ').unwrap_or((entry.as_str(), ""));
            typed.push((name.to_string(), ty.to_string()));
        }
    }
    report.columns.push(TableColumns {
        db: db.to_string(),
        table: table.to_string(),
        columns: typed.clone(),
    });

    let names: Vec<String> = match &req.cols {
        Some(explicit) => explicit.clone(),
        None => typed.into_iter().map(|(n, _)| n).collect(),
    };
    Ok(names)
}

/// Dump every row of `db.table` across `cols` using one request per row.
async fn dump_table(
    retriever: &Retriever<'_>,
    db: &str,
    table: &str,
    cols: &[String],
) -> Result<DumpTable> {
    let d = retriever.dialect();
    let n = retriever
        .retrieve_count(&d.dump_count(db, table))
        .await?
        .min(LIST_CAP);
    // Every row is an independent read; fetch them concurrently (bounded by
    // the engine's own `--threads` semaphore) instead of one at a time.
    // `join_all` preserves input order, so rows still come back in order.
    let exprs: Vec<String> = (0..n).map(|i| d.dump_row_at(db, table, cols, i)).collect();
    let results = future::join_all(exprs.iter().map(|e| retriever.retrieve_string(e))).await;
    let mut rows = Vec::with_capacity(n);
    for r in results {
        match r? {
            Some(raw) => rows.push(split_row(&raw, cols.len())),
            None => rows.push(vec![None; cols.len()]),
        }
    }
    Ok(DumpTable {
        db: db.to_string(),
        table: table.to_string(),
        columns: cols.to_vec(),
        rows,
    })
}

/// Run an interactive SQL shell over a single established retrieval channel.
///
/// Each item yielded by `queries` is treated as a SQL `SELECT` whose scalar
/// result is read back and handed to `on_result(query, value)`. Iteration stops
/// on `exit`/`quit`. Returns the `(dbms, strategy)` in use, or `None` if no
/// retrieval channel could be established (nothing is run). `queries` is pulled
/// lazily, so a caller may block on stdin between results.
pub async fn sql_shell<Q, F>(
    ctx: &DetectCtx,
    hint: Option<&InjectionPoint>,
    queries: Q,
    mut on_result: F,
) -> Result<Option<(Dbms, String)>>
where
    Q: IntoIterator<Item = String>,
    F: FnMut(&str, Option<&str>),
{
    let Some(retriever) = extract::establish(ctx, hint).await? else {
        return Ok(None);
    };
    let d = *retriever.dialect();
    let info = (retriever.dbms, retriever.strategy().label().to_string());
    for raw in queries {
        let q = raw.trim();
        if q.is_empty() {
            continue;
        }
        if q.eq_ignore_ascii_case("exit") || q.eq_ignore_ascii_case("quit") || q == "\\q" {
            break;
        }
        let value = retriever.retrieve_string(&d.as_scalar(q)).await?;
        on_result(q, value.as_deref());
    }
    Ok(Some(info))
}

/// Read a count, then each entry; stops at [`LIST_CAP`].
async fn retrieve_list<F>(retriever: &Retriever<'_>, count_expr: &str, at: F) -> Result<Vec<String>>
where
    F: Fn(usize) -> String,
{
    let n = retriever.retrieve_count(count_expr).await?.min(LIST_CAP);
    let exprs: Vec<String> = (0..n).map(at).collect();
    let results = future::join_all(exprs.iter().map(|e| retriever.retrieve_string(e))).await;
    let mut out = Vec::with_capacity(n);
    for v in results {
        if let Some(v) = v? {
            out.push(v);
        }
    }
    Ok(out)
}
