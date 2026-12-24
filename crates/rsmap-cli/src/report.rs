//! Render a detection report to the console (sqlmap-style) or JSON.

use crate::args::OutputFormat;
use rsmap_core::{DetectionReport, EnumReport};

pub fn print_report(report: &DetectionReport, format: OutputFormat) {
    match format {
        OutputFormat::Json => println!("{}", report.to_json()),
        OutputFormat::Text => print_text(report),
    }
}

fn print_text(report: &DetectionReport) {
    if !report.is_vulnerable() {
        println!("[-] no injection point found at {}", report.url);
        return;
    }
    println!("[+] target appears injectable: {}", report.url);
    println!("[*] {} injection point(s) confirmed:", report.points.len());
    for p in &report.points {
        println!();
        println!("    Parameter: {} ({})", p.parameter, p.place.label());
        println!("      Type:       {}", p.technique.title());
        println!("      Boundary:   {}", p.boundary);
        println!("      Payload:    …{}", p.payload);
        println!("      Confidence: {:.0}%", p.confidence * 100.0);
        if let Some(d) = p.dbms {
            println!("      DBMS:       {d}");
        }
        if !p.note.is_empty() {
            println!("      Note:       {}", p.note);
        }
    }
}

/// Render an enumeration/extraction report.
pub fn print_enum_report(report: &EnumReport, format: OutputFormat) {
    match format {
        OutputFormat::Json => println!("{}", report.to_json()),
        OutputFormat::Text => print_enum_text(report),
    }
}

fn print_enum_text(report: &EnumReport) {
    println!();
    if report.strategy.is_none() {
        println!(
            "[-] could not establish a data-retrieval channel at {}",
            report.url
        );
        return;
    }
    println!(
        "[*] enumeration via {}",
        report.strategy.as_deref().unwrap_or("?")
    );
    if let Some(d) = report.dbms {
        println!("    back-end DBMS: {d}");
    }
    if let Some(b) = &report.banner {
        println!("    banner:        {b}");
    }
    if let Some(u) = &report.current_user {
        println!("    current user:  {u}");
    }
    if let Some(db) = &report.current_db {
        println!("    current db:    {db}");
    }
    if let Some(users) = &report.users {
        println!("    users ({}):", users.len());
        for u in users {
            println!("      - {u}");
        }
    }
    if let Some(dbs) = &report.dbs {
        println!("    databases ({}):", dbs.len());
        for db in dbs {
            println!("      - {db}");
        }
    }
    for (db, tables) in &report.tables {
        println!("    tables in '{db}' ({}):", tables.len());
        for t in tables {
            println!("      - {t}");
        }
    }
    for tc in &report.columns {
        println!(
            "    columns in '{}.{}' ({}):",
            tc.db,
            tc.table,
            tc.columns.len()
        );
        for (name, ty) in &tc.columns {
            if ty.is_empty() {
                println!("      - {name}");
            } else {
                println!("      - {name}  ({ty})");
            }
        }
    }
    if let Some(dump) = &report.dump {
        println!(
            "    dump of '{}.{}' ({} rows):",
            dump.db,
            dump.table,
            dump.rows.len()
        );
        println!("      | {} |", dump.columns.join(" | "));
        for row in &dump.rows {
            let cells: Vec<String> = row
                .iter()
                .map(|c| c.clone().unwrap_or_else(|| "NULL".to_string()))
                .collect();
            println!("      | {} |", cells.join(" | "));
        }
    }
    if let Some((q, v)) = &report.sql_query {
        println!("    sql-query:     {q}");
        println!(
            "      => {}",
            v.clone().unwrap_or_else(|| "NULL".to_string())
        );
    }
    if !report.has_data() {
        println!("    (no data retrieved)");
    }
}
