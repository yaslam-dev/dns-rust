//! A simple DNS query tool written in Rust
//!
//! This tool allows you to perform DNS lookups for domain names using various record types.
//!
//! # Examples
//!
//! ```
//! // Query A record for google.com
//! cargo run -- google.com A
//! 
//! // Query MX record for example.com
//! cargo run -- example.com MX
//! ```

#![forbid(unsafe_code, future_incompatible, rust_2018_idioms)]
#![deny(missing_debug_implementations, nonstandard_style)]
#![warn(missing_docs, missing_doc_code_examples, unreachable_pub)]

use clap::{Arg, Command};
use dns_rust::{lookup, QueryType, DnsError};
use std::net::SocketAddr;

type Result<T> = std::result::Result<T, DnsError>;

fn main() -> Result<()> {
    let matches = Command::new("DNS Query Tool")
        .version("0.1.0")
        .about("A simple DNS query tool written in Rust")
        .arg(
            Arg::new("domain")
                .help("The domain name to query")
                .required(true)
                .index(1),
        )
        .arg(
            Arg::new("record_type")
                .help("The record type to query (A, AAAA, NS, CNAME, MX)")
                .required(true)
                .index(2),
        )
        .arg(
            Arg::new("server")
                .short('s')
                .long("server")
                .value_name("SERVER")
                .help("DNS server to query (default: 8.8.8.8)")
                .default_value("8.8.8.8"),
        )
        .get_matches();

    let domain = matches.get_one::<String>("domain").unwrap();
    let record_type_str = matches.get_one::<String>("record_type").unwrap();
    let server_str = matches.get_one::<String>("server").unwrap();

    let qtype = match record_type_str.to_uppercase().as_str() {
        "A" => QueryType::A,
        "AAAA" => QueryType::AAAA,
        "NS" => QueryType::NS,
        "CNAME" => QueryType::CNAME,
        "MX" => QueryType::MX,
        _ => {
            eprintln!("Unsupported record type: {record_type_str}");
            std::process::exit(1);
        }
    };

    let server = format!("{server_str}:53")
        .parse::<SocketAddr>()
        .map_err(|e| DnsError::ParseError(format!("Invalid server address: {e}")))?;

    println!("Querying {server} for {qtype} record of {domain}");
    println!();

    match lookup(domain, qtype, server) {
        Ok(packet) => {
            println!("DNS Response:");
            println!("=============");
            println!("ID: {}", packet.header.id);
            println!("Response: {}", packet.header.response);
            println!("Authoritative: {}", packet.header.authoritative_answer);
            println!("Truncated: {}", packet.header.truncated_message);
            println!("Recursion Desired: {}", packet.header.recursion_desired);
            println!("Recursion Available: {}", packet.header.recursion_available);
            println!("Result Code: {:?}", packet.header.rescode);
            println!();

            if !packet.questions.is_empty() {
                println!("Questions ({}):", packet.questions.len());
                for question in &packet.questions {
                    println!("  {} {}", question.qtype, question.name);
                }
                println!();
            }

            if !packet.answers.is_empty() {
                println!("Answers ({}):", packet.answers.len());
                for answer in &packet.answers {
                    println!("  {answer}");
                }
                println!();
            }

            if !packet.authorities.is_empty() {
                println!("Authorities ({}):", packet.authorities.len());
                for authority in &packet.authorities {
                    println!("  {authority}");
                }
                println!();
            }

            if !packet.resources.is_empty() {
                println!("Additional Records ({}):", packet.resources.len());
                for resource in &packet.resources {
                    println!("  {resource}");
                }
            }
        }
        Err(e) => {
            eprintln!("DNS query failed: {e}");
            std::process::exit(1);
        }
    }

    Ok(())
}
