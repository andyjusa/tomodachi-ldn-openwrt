mod advertisement;
mod authentication;
mod cltp;
mod crypto;
mod dataplane;
mod network;
#[cfg(target_os = "linux")]
mod nl80211;
mod profile;
#[cfg(target_os = "linux")]
mod radio;
mod wlan;

use std::env;
use std::error::Error;
#[cfg(target_os = "linux")]
use std::path::Path;

fn usage() {
    eprintln!(
        "usage: tomodachi-ldn-host <profile|selftest-advertisement|advertise|host-ap>\n\
         advertise --prod-keys PATH --interface IFACE --source-mac MAC --ssid HEX --server-random HEX --challenge HEX --name TEXT --participant-state PATH --duration SECONDS\n\
         host-ap --prod-keys PATH --interface IFACE --monitor-interface IFACE --source-mac MAC --ssid HEX --server-random HEX --challenge HEX --participant-state PATH"
    );
}

#[cfg(target_os = "linux")]
fn value_after<'a>(args: &'a [String], flag: &str) -> Result<&'a str, Box<dyn Error>> {
    let index = args
        .iter()
        .position(|argument| argument == flag)
        .ok_or_else(|| format!("missing {flag}"))?;
    args.get(index + 1)
        .map(String::as_str)
        .ok_or_else(|| format!("missing value after {flag}").into())
}

#[cfg(target_os = "linux")]
fn parse_hex_array<const N: usize>(value: &str, label: &str) -> Result<[u8; N], Box<dyn Error>> {
    let compact = value.replace(':', "");
    let decoded = hex::decode(compact)?;
    decoded
        .as_slice()
        .try_into()
        .map_err(|_| format!("{label} must contain {N} bytes").into())
}

#[cfg(target_os = "linux")]
fn advertise(args: &[String]) -> Result<(), Box<dyn Error>> {
    let prod_keys = Path::new(value_after(args, "--prod-keys")?);
    let interface = value_after(args, "--interface")?;
    let source_mac = parse_hex_array(value_after(args, "--source-mac")?, "MAC address")?;
    let ssid = parse_hex_array(value_after(args, "--ssid")?, "SSID")?;
    let server_random = parse_hex_array(value_after(args, "--server-random")?, "server random")?;
    let challenge = u64::from_str_radix(value_after(args, "--challenge")?, 16)?;
    let name = value_after(args, "--name")?;
    let participant_state = Path::new(value_after(args, "--participant-state")?);
    let duration = value_after(args, "--duration")?.parse::<u64>()?;
    radio::advertise(
        prod_keys,
        interface,
        source_mac,
        ssid,
        server_random,
        challenge,
        name,
        participant_state,
        duration,
    )
}

#[cfg(target_os = "linux")]
fn host_ap(args: &[String]) -> Result<(), Box<dyn Error>> {
    let prod_keys = Path::new(value_after(args, "--prod-keys")?);
    let interface = value_after(args, "--interface")?;
    let monitor_interface = value_after(args, "--monitor-interface")?;
    let source_mac = parse_hex_array(value_after(args, "--source-mac")?, "MAC address")?;
    let ssid = parse_hex_array::<16>(value_after(args, "--ssid")?, "SSID")?;
    let server_random = parse_hex_array(value_after(args, "--server-random")?, "server random")?;
    let challenge = u64::from_str_radix(value_after(args, "--challenge")?, 16)?;
    let participant_state = Path::new(value_after(args, "--participant-state")?);
    let keys = crypto::ProdKeys::load(prod_keys)?;
    let data_key = keys.derive_data_key(&server_random, profile::LDN_PASSWORD)?;
    let mut access_point = nl80211::AccessPoint::open(
        interface,
        monitor_interface,
        source_mac,
        hex::encode(ssid).into_bytes(),
        ssid,
        server_random,
        challenge,
        participant_state.to_path_buf(),
        profile::DEFAULT_CHANNEL,
        data_key,
    )?;
    access_point.start()?;
    println!("AP_READY interface={interface}");
    access_point.run()
}

#[cfg(not(target_os = "linux"))]
fn host_ap(_args: &[String]) -> Result<(), Box<dyn Error>> {
    Err("host-ap requires Linux nl80211 support".into())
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
        Some("host-ap") => host_ap(&args[1..]),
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
