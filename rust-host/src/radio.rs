use std::error::Error;
use std::ffi::CString;
use std::fs::File;
use std::io::Read;
use std::mem;
use std::os::fd::RawFd;
use std::path::Path;
use std::thread;
use std::time::{Duration, Instant};

use crate::advertisement::HostAdvertisement;
use crate::crypto::ProdKeys;

const ETH_P_ALL: u16 = 0x0003;
const RADIOTAP_EMPTY: [u8; 8] = [0, 0, 8, 0, 0, 0, 0, 0];

struct PacketSocket(RawFd);

impl PacketSocket {
    fn bind(interface: &str) -> Result<Self, Box<dyn Error>> {
        let interface_name = CString::new(interface)?;
        // SAFETY: `interface_name` is a valid NUL-terminated C string.
        let interface_index = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
        if interface_index == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: `socket` receives constant domain/type/protocol values.
        let fd = unsafe {
            libc::socket(
                libc::AF_PACKET,
                libc::SOCK_RAW,
                i32::from(ETH_P_ALL.to_be()),
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: zero is a valid initial representation for sockaddr_ll.
        let mut address: libc::sockaddr_ll = unsafe { mem::zeroed() };
        address.sll_family = libc::AF_PACKET as u16;
        address.sll_protocol = ETH_P_ALL.to_be();
        address.sll_ifindex = interface_index as i32;
        // SAFETY: `address` points to an initialized sockaddr_ll of the supplied size.
        let result = unsafe {
            libc::bind(
                fd,
                (&raw const address).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if result < 0 {
            // SAFETY: `fd` was returned by socket and is owned here.
            unsafe { libc::close(fd) };
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self(fd))
    }

    fn send(&self, packet: &[u8]) -> Result<(), Box<dyn Error>> {
        // SAFETY: packet points to `packet.len()` readable bytes for the duration of the call.
        let sent = unsafe {
            libc::send(
                self.0,
                packet.as_ptr().cast::<libc::c_void>(),
                packet.len(),
                0,
            )
        };
        if sent < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if sent as usize != packet.len() {
            return Err("short AF_PACKET write".into());
        }
        Ok(())
    }
}

impl Drop for PacketSocket {
    fn drop(&mut self) {
        // SAFETY: this type uniquely owns the descriptor.
        unsafe { libc::close(self.0) };
    }
}

fn random_bytes<const N: usize>() -> Result<[u8; N], Box<dyn Error>> {
    let mut value = [0_u8; N];
    File::open("/dev/urandom")?.read_exact(&mut value)?;
    Ok(value)
}

pub fn advertise(
    prod_keys_path: &Path,
    interface: &str,
    source_mac: [u8; 6],
    duration_seconds: u64,
) -> Result<(), Box<dyn Error>> {
    if duration_seconds == 0 || duration_seconds > 3600 {
        return Err("duration must be between 1 and 3600 seconds".into());
    }
    let keys = ProdKeys::load(prod_keys_path)?;
    let frame = HostAdvertisement {
        source_mac,
        name: b"Hello!",
        ssid: random_bytes()?,
        server_random: random_bytes()?,
        nonce: random_bytes()?,
        challenge: u64::from_be_bytes(random_bytes()?),
        network_number: 42,
    }
    .encode(&keys)?;
    let mut radiotap_frame = Vec::with_capacity(RADIOTAP_EMPTY.len() + frame.len());
    radiotap_frame.extend_from_slice(&RADIOTAP_EMPTY);
    radiotap_frame.extend_from_slice(&frame);

    let socket = PacketSocket::bind(interface)?;
    let deadline = Instant::now() + Duration::from_secs(duration_seconds);
    let mut count = 0_u64;
    while Instant::now() < deadline {
        socket.send(&radiotap_frame)?;
        count += 1;
        thread::sleep(Duration::from_millis(100));
    }
    println!("sent {count} LDN advertisements on {interface}");
    Ok(())
}
