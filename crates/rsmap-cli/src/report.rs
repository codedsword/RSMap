//! Render a detection report to the console (sqlmap-style) or JSON.

use crate::args::OutputFormat;
use rsmap_core::DetectionReport;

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
