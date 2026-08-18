mod advertisement;
mod cltp;
mod crypto;
mod network;
mod profile;
#[cfg(target_os = "linux")]
mod radio;

use std::env;
use std::error::Error;
use std::path::Path;

fn usage() {
    eprintln!(
        "usage: tomodachi-ldn-host <profile|selftest-advertisement|advertise>\n\
         advertise --prod-keys PATH --interface IFACE --source-mac MAC --duration SECONDS"
    );
}

fn value_after<'a>(args: &'a [String], flag: &str) -> Result<&'a str, Box<dyn Error>> {
    let index = args
        .iter()
        .position(|argument| argument == flag)
        .ok_or_else(|| format!("missing {flag}"))?;
    args.get(index + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value after {flag}").into())
}

fn parse_mac(value: &str) -> Result<[u8; 6], Box<dyn Error>> {
    let compact = value.replace(':', "");
    let decoded = hex::decode(compact)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| "MAC address must contain six bytes".into())
}

#[cfg(target_os = "linux")]
fn advertise(args: &[String]) -> Result<(), Box<dyn Error>> {
    let prod_keys = Path::new(value_after(args, "--prod-keys")?);
    let interface = value_after(args, "--interface")?;
    let source_mac = parse_mac(value_after(args, "--source-mac")?)?;
    let duration = value_after(args, "--duration")?.parse::<u64>()?;
    radio::advertise(prod_keys, interface, source_mac, duration)
}

#[cfg(not(target_os = "linux"))]
fn advertise(_args: &[String]) -> Result<(), Box<dyn Error>> {
    Err("advertise requires Linux AF_PACKET support".into())
}

fn run() -> Result<(), Box<dyn Error>> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("profile") if args.len() == 1 => {
            println!("{}", profile::PROFILE_JSON);
            Ok(())
        }
        Some("selftest-advertisement") if args.len() == 1 => {
            println!("{}", advertisement::selftest_packet_hex()?);
            Ok(())
        }
        Some("advertise") => advertise(&args[1..]),
        _ => {
            usage();
            Err("invalid command line".into())
        }
    }
}

fn main() {
    if let Err(error) = run() {
        eprintln!("error: {error}");
        std::process::exit(1);
    }
}
