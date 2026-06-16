use std::collections::HashSet;
use std::io::{stdin, stdout, Write};
use std::net::{SocketAddr, TcpStream};
use std::time::Duration;
use reqwest::blocking::Client;
use serde::Deserialize;
use trust_dns_resolver::Resolver;
use trust_dns_resolver::config::*;
use indicatif::{ProgressBar, ProgressStyle};

#[derive(Deserialize, Clone, Debug)]
struct CrtShEntry {
    name_value: String,
}

#[derive(Debug, Clone)]
struct Subdomain {
    domain: String,
    open_ports: Vec<u16>,
}

const COMMON_PORTS: &[u16] = &[
    21, 22, 25, 80, 443, 8080, 8443, 3306, 5432, 27017,
];

fn scan_ports(domain: &str) -> Vec<u16> {
    let resolver = Resolver::new(ResolverConfig::default(), ResolverOpts::default()).unwrap();
    let lookup = match resolver.lookup_ip(domain) {
        Ok(l) => l,
        Err(_) => return Vec::new(),
    };

    let timeout = Duration::from_millis(500);
    let mut open = Vec::new();

    for &port in COMMON_PORTS.iter() {
        let mut port_open = false;
        for ip in lookup.iter() {
            let sock = SocketAddr::new(ip, port);
            if TcpStream::connect_timeout(&sock, timeout).is_ok() {
                port_open = true;
                break;
            }
        }
        if port_open {
            open.push(port);
        }
    }

    open
}

fn enumerate(http_client: &Client, target: &str) -> Result<Vec<Subdomain>, Box<dyn std::error::Error>> {
    println!("Contacting crt.sh...");

    let url = format!("https://crt.sh/?q=%25.{}&output=json", target);
    // retry 3 volte
    let mut last_error: Option<reqwest::Error> = None;
    for attempt in 1..=3 {
        println!("Tentativo {}/3...", attempt);
        match http_client.get(&url).send() {
            Ok(res) => {
                let body = res.text()?;
                if body.is_empty() || body.starts_with('<') {
                    return Err(format!("crt.sh non ha risultati per {}", target).into());
                }
                let entries: Vec<CrtShEntry> = serde_json::from_str(&body)?;
                println!("Trovate {} entries", entries.len());

                let mut subdomains: HashSet<String> = entries
                    .into_iter()
                    .flat_map(|entry| {
                        entry.name_value
                            .split('\n')
                            .map(|s| s.trim().to_string())
                            .collect::<Vec<String>>()
                    })
                    .filter(|s| s != target)
                    .filter(|s| !s.contains('*'))
                    .collect();

                subdomains.insert(target.to_string());
                println!("Resolving {} sottodomini...", subdomains.len());

                let resolver = Resolver::new(ResolverConfig::default(), ResolverOpts::default()).unwrap();

                let resolved: Vec<String> = subdomains
                    .into_iter()
                    .filter(|d| resolver.lookup_ip(d).is_ok())
                    .collect();

                let total = resolved.len();
                let pb = ProgressBar::new(total as u64);
                pb.set_style(
                    ProgressStyle::with_template("{spinner:.green} [{elapsed_precise}] [{bar:40.cyan/blue}] {pos}/{len} {msg}")
                        .unwrap()
                        .progress_chars("#>-"),
                );

                let mut results = Vec::with_capacity(total);
                for (idx, domain) in resolved.into_iter().enumerate() {
                    pb.set_message(format!("Scanning {}", domain));
                    pb.set_position(idx as u64);
                    let open_ports = scan_ports(&domain);
                    results.push(Subdomain { domain, open_ports });
                }
                pb.finish_with_message("Scan completo");

                return Ok(results);
            }
            Err(e) => {
                println!("Tentativo {} fallito: {}", attempt, e);
                last_error = Some(e);
                std::thread::sleep(std::time::Duration::from_secs(3));
            }
        }
    }

    Err(Box::new(last_error.unwrap()))
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut target = String::new();
    print!("Enter target domain: ");
    stdout().flush()?;
    stdin().read_line(&mut target)?;
    let target = target.trim();
    if target.is_empty() {
        return Err("Target domain cannot be empty".into());
    }

    let http_client = Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .user_agent("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
        .build()?;

    println!("Enumerating subdomains for: {}", target);

    let subdomains = enumerate(&http_client, target)?;

    println!("\nFound {} active subdomains:", subdomains.len());
    for subdomain in &subdomains {
        println!("  {} - open ports: {:?}", subdomain.domain, subdomain.open_ports);
    }

    Ok(())
}
