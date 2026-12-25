//! Cross-DBMS error-signature table used for fingerprinting and error-based
//! detection. Ported in spirit from sqlmap's `xml/errors.xml`.

use crate::Dbms;
use once_cell::sync::Lazy;
use regex::Regex;

/// A compiled error signature mapping a response pattern to a DBMS.
pub struct ErrorSignature {
    pub dbms: Dbms,
    pub regex: Regex,
}

/// All known DBMS error signatures, compiled once.
pub static ERROR_SIGNATURES: Lazy<Vec<ErrorSignature>> = Lazy::new(|| {
    let raw: &[(Dbms, &str)] = &[
        // MySQL / MariaDB
        (Dbms::MySql, r"SQL syntax.*?MySQL"),
        (Dbms::MySql, r"Warning.*?\bmysqli?_"),
        (Dbms::MySql, r"MySQLSyntaxErrorException"),
        (Dbms::MySql, r"valid MySQL result"),
        (
            Dbms::MySql,
            r"check the manual that (corresponds to|fits) your (MySQL|MariaDB) server version",
        ),
        (Dbms::MySql, r"Unknown column '[^ ]+' in 'field list'"),
        (Dbms::MySql, r"You have an error in your SQL syntax"),
        (Dbms::MySql, r"XPATH syntax error: '"),
        (Dbms::MySql, r"MariaDB server version for the right syntax"),
        // PostgreSQL
        (Dbms::PostgreSql, r"PostgreSQL.*?ERROR"),
        (Dbms::PostgreSql, r"Warning.*?\bpg_"),
        (Dbms::PostgreSql, r"valid PostgreSQL result"),
        (Dbms::PostgreSql, r"PG::SyntaxError:"),
        (Dbms::PostgreSql, r"org\.postgresql\.util\.PSQLException"),
        (Dbms::PostgreSql, r"ERROR:\s\ssyntax error at or near"),
        // Distinctively PostgreSQL; also the exact message our own
        // error-based payloads trigger (a failed CAST), so error-based
        // detection depends on recognizing it. Missing this live against a
        // real PostgreSQL target silently blocked error-based entirely, even
        // though retrieval through the channel already worked once past the
        // gate.
        (Dbms::PostgreSql, r"invalid input syntax for"),
        // Microsoft SQL Server
        (Dbms::MsSql, r"Driver.*? SQL[\-\_\ ]*Server"),
        (Dbms::MsSql, r"OLE DB.*? SQL Server"),
        (Dbms::MsSql, r"\bSQL Server[^&<>]+Driver"),
        (Dbms::MsSql, r"Warning.*?\b(mssql|sqlsrv)_"),
        (Dbms::MsSql, r"Microsoft SQL Native Client error"),
        (
            Dbms::MsSql,
            r"Unclosed quotation mark after the character string",
        ),
        (Dbms::MsSql, r"System\.Data\.SqlClient\.SqlException"),
        (Dbms::MsSql, r"Incorrect syntax near"),
        // Oracle
        (Dbms::Oracle, r"\bORA-\d{5}"),
        (Dbms::Oracle, r"Oracle error"),
        (Dbms::Oracle, r"Oracle.*?Driver"),
        (Dbms::Oracle, r"Warning.*?\boci_"),
        (Dbms::Oracle, r"quoted string not properly terminated"),
        // SQLite
        (Dbms::Sqlite, r"SQLite/JDBCDriver"),
        (Dbms::Sqlite, r"SQLite\.Exception"),
        (Dbms::Sqlite, r"System\.Data\.SQLite\.SQLiteException"),
        (Dbms::Sqlite, r"Warning.*?\bsqlite_"),
        (Dbms::Sqlite, r"\[SQLITE_ERROR\]"),
        (Dbms::Sqlite, r"sqlite3.OperationalError:"),
        // IBM DB2
        (Dbms::Db2, r"CLI Driver.*?DB2"),
        (Dbms::Db2, r"DB2 SQL error"),
        (Dbms::Db2, r"\bdb2_\w+\("),
        (Dbms::Db2, r"SQLCODE[=:\d, -]+SQLSTATE"),
        // Firebird
        (Dbms::Firebird, r"Dynamic SQL Error"),
        (Dbms::Firebird, r"Warning.*?\bibase_"),
        (Dbms::Firebird, r"org\.firebirdsql\.jdbc"),
        // Sybase
        (Dbms::Sybase, r"Warning.*?\bsybase_"),
        (Dbms::Sybase, r"Sybase message"),
        (Dbms::Sybase, r"Sybase.*?Server message"),
    ];

    raw.iter()
        .filter_map(|(dbms, pat)| {
            Regex::new(&format!("(?i){pat}"))
                .ok()
                .map(|regex| ErrorSignature { dbms: *dbms, regex })
        })
        .collect()
});

/// Return the first DBMS whose error signature matches `body`, if any.
pub fn match_error(body: &str) -> Option<Dbms> {
    ERROR_SIGNATURES
        .iter()
        .find(|sig| sig.regex.is_match(body))
        .map(|sig| sig.dbms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_mysql_syntax_error() {
        let body = "You have an error in your SQL syntax; check the manual \
                    that corresponds to your MySQL server version";
        assert_eq!(match_error(body), Some(Dbms::MySql));
    }

    #[test]
    fn detects_postgres_error() {
        let body = "Query failed: ERROR:  syntax error at or near \"x\"";
        assert_eq!(match_error(body), Some(Dbms::PostgreSql));
    }

    #[test]
    fn detects_postgres_invalid_input_syntax_error() {
        // The exact phrasing seen live against a real PostgreSQL 16 target,
        // via a driver (psycopg2) that reformats the message and drops the
        // "ERROR:" prefix the other PostgreSQL patterns rely on.
        let body = "Database error: invalid input syntax for type integer: \"~x~\"";
        assert_eq!(match_error(body), Some(Dbms::PostgreSql));
    }

    #[test]
    fn detects_mssql_error() {
        let body = "Unclosed quotation mark after the character string ''.";
        assert_eq!(match_error(body), Some(Dbms::MsSql));
    }

    #[test]
    fn detects_oracle_error() {
        assert_eq!(match_error("ORA-01756: quoted string"), Some(Dbms::Oracle));
    }

    #[test]
    fn clean_page_has_no_signature() {
        assert_eq!(match_error("<html>welcome home</html>"), None);
    }
}
