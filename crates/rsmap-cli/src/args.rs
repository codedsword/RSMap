//! Command-line interface, with flags named to match sqlmap for drop-in use.

use clap::{ArgAction, Parser, ValueEnum};
use rsmap_core::Tamper;
use rsmap_http::Auth;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    Text,
    Json,
}

/// RSMap — a fast, light Rust port of sqlmap (v0.2: detection + enumeration).
#[derive(Debug, Parser)]
#[command(name = "rsmap", version, about, long_about = None)]
pub struct Args {
    // ---- Target ----
    /// Target URL (e.g. "http://host/vuln.php?id=1").
    #[arg(short = 'u', long = "url", value_name = "URL")]
    pub url: Option<String>,

    /// Data string for a POST request (e.g. "id=1&q=x").
    #[arg(long = "data", value_name = "DATA")]
    pub data: Option<String>,

    /// HTTP Cookie header value.
    #[arg(long = "cookie", value_name = "COOKIE")]
    pub cookie: Option<String>,

    /// Extra header "Name: Value" (repeatable).
    #[arg(short = 'H', long = "header", value_name = "HEADER", action = ArgAction::Append)]
    pub header: Vec<String>,

    /// Force HTTP method (GET/POST).
    #[arg(long = "method", value_name = "METHOD")]
    pub method: Option<String>,

    /// Load the full HTTP request from a file (Burp/log format).
    #[arg(short = 'r', long = "request-file", value_name = "FILE")]
    pub request_file: Option<String>,

    /// Treat a `-r` request as HTTPS.
    #[arg(long = "force-ssl", action = ArgAction::SetTrue)]
    pub force_ssl: bool,

    // ---- Detection scope ----
    /// Testable parameter(s) to focus on (comma-separated). Default: all.
    #[arg(short = 'p', long = "param", value_name = "PARAM")]
    pub param: Option<String>,

    /// Force back-end DBMS (e.g. mysql, postgresql, mssql).
    #[arg(long = "dbms", value_name = "DBMS")]
    pub dbms: Option<String>,

    /// Techniques to use, as sqlmap letters (B/E/U/S/T).
    #[arg(long = "technique", value_name = "TECH", default_value = "BEUT")]
    pub technique: String,

    /// Level of tests to perform (1-5).
    #[arg(long = "level", value_name = "LEVEL", default_value_t = 1)]
    pub level: u8,

    /// Risk of tests to perform (1-3).
    #[arg(long = "risk", value_name = "RISK", default_value_t = 1)]
    pub risk: u8,

    // ---- Page comparison ----
    /// Match this string to mark a TRUE page.
    #[arg(long = "string", value_name = "STRING")]
    pub string: Option<String>,

    /// Match absence of this string to mark a TRUE page.
    #[arg(long = "not-string", value_name = "STRING")]
    pub not_string: Option<String>,

    /// Match this regexp to mark a TRUE page.
    #[arg(long = "regexp", value_name = "REGEXP")]
    pub regexp: Option<String>,

    // ---- Request engine ----
    /// Max concurrent requests.
    #[arg(long = "threads", value_name = "N", default_value_t = 1)]
    pub threads: usize,

    /// Seconds to wait for a response.
    #[arg(long = "timeout", value_name = "SECS", default_value_t = 30)]
    pub timeout: u64,

    /// Retries on connection failure.
    #[arg(long = "retries", value_name = "N", default_value_t = 3)]
    pub retries: u32,

    /// Delay in seconds between each request.
    #[arg(long = "delay", value_name = "SECS", default_value_t = 0)]
    pub delay: u64,

    /// Seconds of delay for time-based payloads.
    #[arg(long = "time-sec", value_name = "SECS", default_value_t = 5)]
    pub time_sec: u32,

    /// Max column count to try for UNION detection.
    #[arg(long = "union-cols", value_name = "N", default_value_t = 10)]
    pub union_cols: usize,

    /// Proxy URL (e.g. http://127.0.0.1:8080).
    #[arg(long = "proxy", value_name = "URL")]
    pub proxy: Option<String>,

    /// HTTP User-Agent header.
    #[arg(short = 'A', long = "user-agent", value_name = "UA")]
    pub user_agent: Option<String>,

    // ---- Evasion & request realism (v0.4) ----
    /// Tamper payloads for WAF/IDS evasion (comma-separated script names,
    /// e.g. "space2comment,randomcase").
    #[arg(long = "tamper", value_name = "SCRIPTS")]
    pub tamper: Option<String>,

    /// HTTP auth type: "basic" or "bearer".
    #[arg(long = "auth-type", value_name = "TYPE")]
    pub auth_type: Option<String>,

    /// HTTP auth credentials ("user:pass" for basic; the token for bearer).
    #[arg(long = "auth-cred", value_name = "CRED")]
    pub auth_cred: Option<String>,

    /// Name of the anti-CSRF token field to read and resend on each request.
    #[arg(long = "csrf-token", value_name = "NAME")]
    pub csrf_token: Option<String>,

    /// URL to fetch the anti-CSRF token from (default: the target URL).
    #[arg(long = "csrf-url", value_name = "URL")]
    pub csrf_url: Option<String>,

    /// Force HTTP/2 with prior knowledge (needed for cleartext h2c).
    #[arg(long = "http2", action = ArgAction::SetTrue)]
    pub http2: bool,

    /// Route traffic through the Tor SOCKS proxy.
    #[arg(long = "tor", action = ArgAction::SetTrue)]
    pub tor: bool,

    /// Tor SOCKS port (with --tor).
    #[arg(long = "tor-port", value_name = "PORT", default_value_t = 9050)]
    pub tor_port: u16,

    // ---- Output / behavior ----
    /// Never ask for input; use defaults.
    #[arg(long = "batch", action = ArgAction::SetTrue)]
    pub batch: bool,

    /// Session file: resume a prior run's confirmed injection points from here
    /// (skipping re-detection) and save this run's points to it afterwards.
    #[arg(short = 's', long = "session", value_name = "FILE")]
    pub session: Option<String>,

    /// Output format.
    #[arg(long = "output-format", value_enum, default_value_t = OutputFormat::Text)]
    pub output_format: OutputFormat,

    /// Verbosity (repeatable: -v, -vv).
    #[arg(short = 'v', action = ArgAction::Count)]
    pub verbose: u8,

    // ---- Enumeration / extraction (v0.2) ----
    /// Retrieve the DBMS banner/version.
    #[arg(long = "banner", action = ArgAction::SetTrue)]
    pub banner: bool,
    /// Retrieve the current DBMS user.
    #[arg(long = "current-user", action = ArgAction::SetTrue)]
    pub current_user: bool,
    /// Retrieve the current database name.
    #[arg(long = "current-db", action = ArgAction::SetTrue)]
    pub current_db: bool,
    /// Enumerate DBMS users.
    #[arg(long = "users", action = ArgAction::SetTrue)]
    pub users: bool,
    /// Enumerate databases.
    #[arg(long = "dbs", action = ArgAction::SetTrue)]
    pub dbs: bool,
    /// Enumerate tables (optionally within -D).
    #[arg(long = "tables", action = ArgAction::SetTrue)]
    pub tables: bool,
    /// Enumerate columns (needs -T, optionally -D).
    #[arg(long = "columns", action = ArgAction::SetTrue)]
    pub columns: bool,
    /// Dump table rows (needs -T, optionally -D/-C).
    #[arg(long = "dump", action = ArgAction::SetTrue)]
    pub dump: bool,
    /// Database to enumerate/dump from.
    #[arg(short = 'D', value_name = "DB")]
    pub db: Option<String>,
    /// Table to enumerate/dump from.
    #[arg(short = 'T', value_name = "TABLE")]
    pub table: Option<String>,
    /// Columns to retrieve (comma-separated).
    #[arg(short = 'C', value_name = "COLS")]
    pub cols: Option<String>,
    /// Run a single SQL SELECT and print its scalar result.
    #[arg(long = "sql-query", value_name = "QUERY")]
    pub sql_query: Option<String>,
    /// Interactive SQL shell: read SELECTs from stdin, print each result.
    #[arg(long = "sql-shell", action = ArgAction::SetTrue)]
    pub sql_shell: bool,

    // ---- Reserved for later phases (accepted, not yet implemented) ----
    /// Spawn an OS shell (v0.6).
    #[arg(long = "os-shell", action = ArgAction::SetTrue)]
    pub os_shell: bool,
}

impl Args {
    /// Names of reserved flags the user set that this version doesn't implement.
    pub fn unimplemented_requested(&self) -> Vec<&'static str> {
        let mut v = Vec::new();
        if self.os_shell {
            v.push("--os-shell");
        }
        v
    }

    /// Parse `--tamper` into a tamper chain, erroring on an unknown name.
    pub fn tamper_chain(&self) -> Result<Vec<Tamper>, String> {
        let Some(list) = &self.tamper else {
            return Ok(Vec::new());
        };
        list.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|name| {
                Tamper::parse(name)
                    .ok_or_else(|| format!("unknown tamper '{name}'; known: {:?}", Tamper::names()))
            })
            .collect()
    }

    /// Parse `--auth-type`/`--auth-cred` into an [`Auth`], if given.
    pub fn auth(&self) -> Result<Option<Auth>, String> {
        let Some(ty) = &self.auth_type else {
            return Ok(None);
        };
        let cred = self
            .auth_cred
            .as_ref()
            .ok_or("--auth-type needs --auth-cred")?;
        Ok(Some(match ty.trim().to_ascii_lowercase().as_str() {
            "basic" => {
                let (user, pass) = cred
                    .split_once(':')
                    .ok_or("--auth-cred for basic must be 'user:pass'")?;
                Auth::Basic {
                    user: user.to_string(),
                    pass: pass.to_string(),
                }
            }
            "bearer" => Auth::Bearer(cred.clone()),
            other => return Err(format!("unsupported --auth-type '{other}' (basic|bearer)")),
        }))
    }

    /// The proxy URL to use: `--tor` (a SOCKS proxy) takes precedence over
    /// `--proxy`.
    pub fn effective_proxy(&self) -> Option<String> {
        if self.tor {
            // socks5h: resolve DNS through Tor, required for .onion targets.
            Some(format!("socks5h://127.0.0.1:{}", self.tor_port))
        } else {
            self.proxy.clone()
        }
    }

    /// Whether any enumeration/extraction flag was set.
    pub fn wants_enumeration(&self) -> bool {
        self.banner
            || self.current_user
            || self.current_db
            || self.users
            || self.dbs
            || self.tables
            || self.columns
            || self.dump
            || self.sql_query.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args_from(argv: &[&str]) -> Args {
        Args::parse_from(std::iter::once("rsmap").chain(argv.iter().copied()))
    }

    #[test]
    fn tamper_chain_parses_and_rejects_unknown() {
        let a = args_from(&[
            "-u",
            "http://h/?id=1",
            "--tamper",
            "space2comment, randomcase",
        ]);
        assert_eq!(a.tamper_chain().unwrap().len(), 2);
        let bad = args_from(&["-u", "http://h/?id=1", "--tamper", "nope"]);
        assert!(bad.tamper_chain().is_err());
    }

    #[test]
    fn auth_basic_needs_user_colon_pass() {
        let ok = args_from(&["-u", "x", "--auth-type", "basic", "--auth-cred", "u:p"]);
        assert!(matches!(ok.auth().unwrap(), Some(Auth::Basic { .. })));
        let bad = args_from(&["-u", "x", "--auth-type", "basic", "--auth-cred", "nopass"]);
        assert!(bad.auth().is_err());
        let missing = args_from(&["-u", "x", "--auth-type", "basic"]);
        assert!(missing.auth().is_err());
    }

    #[test]
    fn auth_bearer_and_none() {
        let b = args_from(&["-u", "x", "--auth-type", "bearer", "--auth-cred", "tok"]);
        assert!(matches!(b.auth().unwrap(), Some(Auth::Bearer(_))));
        assert!(args_from(&["-u", "x"]).auth().unwrap().is_none());
    }

    #[test]
    fn tor_overrides_proxy_with_socks() {
        let a = args_from(&[
            "-u",
            "x",
            "--tor",
            "--tor-port",
            "9150",
            "--proxy",
            "http://p:8080",
        ]);
        assert_eq!(
            a.effective_proxy().as_deref(),
            Some("socks5h://127.0.0.1:9150")
        );
        let p = args_from(&["-u", "x", "--proxy", "http://p:8080"]);
        assert_eq!(p.effective_proxy().as_deref(), Some("http://p:8080"));
    }
}
