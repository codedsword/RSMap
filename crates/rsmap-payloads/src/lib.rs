//! Payload data and per-DBMS dialect definitions for RSMap.
//!
//! This crate is the lowest layer: it has no dependency on the engine. It owns
//! the canonical [`Dbms`] enum, the cross-DBMS error-signature table used for
//! fingerprinting, and the technique payload templates. In v0.1 the data is
//! encoded as typed Rust tables (MySQL-first). Later phases can grow these
//! tables or load them from sqlmap's XML, without touching the engine.

pub mod dialect;
pub mod errors;
pub mod generic;
pub mod mysql;
pub mod tamper;

use serde::{Deserialize, Serialize};
use std::fmt;

/// A database management system backend.
///
/// Mirrors sqlmap's supported-DBMS list. v0.1 fully tunes payloads for
/// [`Dbms::MySql`] but recognizes the others via error signatures.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Dbms {
    MySql,
    PostgreSql,
    MsSql,
    Oracle,
    Sqlite,
    Db2,
    Firebird,
    Sybase,
    Unknown,
}

impl Dbms {
    /// Human-readable name matching sqlmap's conventions.
    pub fn name(self) -> &'static str {
        match self {
            Dbms::MySql => "MySQL",
            Dbms::PostgreSql => "PostgreSQL",
            Dbms::MsSql => "Microsoft SQL Server",
            Dbms::Oracle => "Oracle",
            Dbms::Sqlite => "SQLite",
            Dbms::Db2 => "IBM DB2",
            Dbms::Firebird => "Firebird",
            Dbms::Sybase => "Sybase",
            Dbms::Unknown => "unknown",
        }
    }

    /// Parse a user-supplied `--dbms` value (case-insensitive, aliases).
    pub fn parse(s: &str) -> Option<Dbms> {
        let s = s.trim().to_ascii_lowercase();
        Some(match s.as_str() {
            "mysql" | "mariadb" | "maria" => Dbms::MySql,
            "postgres" | "postgresql" | "pgsql" | "pg" => Dbms::PostgreSql,
            "mssql" | "sqlserver" | "sql server" | "microsoft sql server" => Dbms::MsSql,
            "oracle" => Dbms::Oracle,
            "sqlite" | "sqlite3" => Dbms::Sqlite,
            "db2" | "ibm db2" => Dbms::Db2,
            "firebird" => Dbms::Firebird,
            "sybase" => Dbms::Sybase,
            _ => return None,
        })
    }
}

impl fmt::Display for Dbms {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The four detection techniques implemented in v0.1 (plus stacked queries,
/// reserved for a later phase). Letters match sqlmap's `--technique` set.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Technique {
    /// `B` — boolean-based blind.
    BooleanBlind,
    /// `E` — error-based.
    Error,
    /// `U` — UNION query-based.
    Union,
    /// `S` — stacked queries (reserved, not implemented in v0.1).
    StackedQuery,
    /// `T` — time-based blind.
    TimeBlind,
}

impl Technique {
    pub fn letter(self) -> char {
        match self {
            Technique::BooleanBlind => 'B',
            Technique::Error => 'E',
            Technique::Union => 'U',
            Technique::StackedQuery => 'S',
            Technique::TimeBlind => 'T',
        }
    }

    pub fn from_letter(c: char) -> Option<Technique> {
        Some(match c.to_ascii_uppercase() {
            'B' => Technique::BooleanBlind,
            'E' => Technique::Error,
            'U' => Technique::Union,
            'S' => Technique::StackedQuery,
            'T' => Technique::TimeBlind,
            _ => return None,
        })
    }

    pub fn title(self) -> &'static str {
        match self {
            Technique::BooleanBlind => "boolean-based blind",
            Technique::Error => "error-based",
            Technique::Union => "UNION query",
            Technique::StackedQuery => "stacked queries",
            Technique::TimeBlind => "time-based blind",
        }
    }
}

/// How an injected payload is combined with the original parameter value.
///
/// sqlmap wraps payloads in prefixes/suffixes that close the surrounding SQL
/// context. v0.1 covers the common unquoted-numeric and single-quote contexts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Boundary {
    /// Text placed before the payload (e.g. `'`, `')`, empty for numeric).
    pub prefix: &'static str,
    /// Text placed after the payload (e.g. a comment that swallows the rest).
    pub suffix: &'static str,
    /// Human label for reporting.
    pub label: &'static str,
    /// Lowest `--level` at which this boundary is tried. sqlmap widens the
    /// boundary set as the level rises; level 1 covers the two most common
    /// contexts, level 2 adds double-quoted, level 3+ adds the parenthesised
    /// variants.
    pub min_level: u8,
}

/// Default injection boundaries, ordered most-common-first.
pub fn default_boundaries() -> &'static [Boundary] {
    &[
        Boundary {
            prefix: "",
            suffix: "",
            label: "unquoted numeric",
            min_level: 1,
        },
        Boundary {
            prefix: "'",
            suffix: "-- -",
            label: "single-quoted string",
            min_level: 1,
        },
        Boundary {
            prefix: "\"",
            suffix: "-- -",
            label: "double-quoted string",
            min_level: 2,
        },
        Boundary {
            prefix: "')",
            suffix: "-- -",
            label: "single-quoted, parenthesis",
            min_level: 3,
        },
        Boundary {
            prefix: ")",
            suffix: "-- -",
            label: "unquoted, parenthesis",
            min_level: 3,
        },
    ]
}

/// Boundaries in scope for a given `--level`, most-common-first.
pub fn boundaries_for(level: u8) -> Vec<&'static Boundary> {
    default_boundaries()
        .iter()
        .filter(|b| b.min_level <= level)
        .collect()
}

#[cfg(test)]
mod boundary_tests {
    use super::*;

    #[test]
    fn level_widens_the_boundary_set() {
        assert_eq!(boundaries_for(1).len(), 2);
        assert_eq!(boundaries_for(2).len(), 3);
        assert_eq!(boundaries_for(3).len(), 5);
        assert_eq!(boundaries_for(5).len(), 5);
        // Level 1 must always include the plain numeric context.
        assert!(boundaries_for(1)
            .iter()
            .any(|b| b.label == "unquoted numeric"));
    }
}
