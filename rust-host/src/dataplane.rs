use aes::Aes128;
use ccm::Ccm;
use ccm::aead::{AeadInPlace, KeyInit};
use ccm::consts::{U8, U13};
use std::error::Error;
use std::ffi::CString;
use std::mem;
use std::os::fd::RawFd;
use std::thread;
use std::time::{Duration, Instant};

type AesCcm = Ccm<Aes128, U8, U13>;

const ETH_P_ALL: u16 = 0x0003;
const AF_PACKET: i32 = 17;
const RADIOTAP_EMPTY: [u8; 8] = [0, 0, 8, 0, 0, 0, 0, 0];
const HOST_IP: [u8; 4] = [169, 254, 42, 1];
const CLIENT_IP: [u8; 4] = [169, 254, 42, 2];
const BROADCAST: [u8; 6] = [0xff; 6];
const UDP_TRIGGER: [u8; 4] = [1, 0, 0, 0];

struct MonitorSocket(RawFd);

#[repr(C)]
struct SockAddrLl {
    family: u16,
    protocol: u16,
    ifindex: i32,
    hardware_type: u16,
    packet_type: u8,
    address_length: u8,
    address: [u8; 8],
}

impl MonitorSocket {
    fn bind(interface: &str) -> Result<Self, Box<dyn Error>> {
        let interface_name = CString::new(interface)?;
        // SAFETY: interface_name is a valid NUL-terminated C string.
        let interface_index = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
        if interface_index == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: socket receives constant Linux packet-socket parameters.
        let fd = unsafe { libc::socket(AF_PACKET, libc::SOCK_RAW, i32::from(ETH_P_ALL.to_be())) };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: zero is a valid initial representation for sockaddr_ll.
        let mut address: SockAddrLl = unsafe { mem::zeroed() };
        address.family = AF_PACKET as u16;
        address.protocol = ETH_P_ALL.to_be();
        address.ifindex = interface_index as i32;
        // SAFETY: address points to an initialized sockaddr_ll.
        let result = unsafe {
            libc::bind(
                fd,
                (&raw const address).cast::<libc::sockaddr>(),
                mem::size_of::<SockAddrLl>() as libc::socklen_t,
            )
        };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            // SAFETY: fd is owned here.
            unsafe { libc::close(fd) };
            return Err(error.into());
        }
        Ok(Self(fd))
    }

    fn send(&self, frame: &[u8]) -> Result<(), Box<dyn Error>> {
        let mut packet = Vec::with_capacity(RADIOTAP_EMPTY.len() + frame.len());
        packet.extend_from_slice(&RADIOTAP_EMPTY);
        packet.extend_from_slice(frame);
        // SAFETY: packet points to readable memory for the duration of send.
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
            return Err("short monitor frame write".into());
        }
        Ok(())
    }

    fn receive(&self, timeout: Duration) -> Result<Option<Vec<u8>>, Box<dyn Error>> {
        let milliseconds = match i32::try_from(timeout.as_millis()) {
            Ok(value) => value,
            Err(_) => i32::MAX,
        };
        let mut descriptor = libc::pollfd {
            fd: self.0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: descriptor points to one initialized pollfd.
        let ready = unsafe { libc::poll(&raw mut descriptor, 1, milliseconds) };
        if ready < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if ready == 0 {
            return Ok(None);
        }
        let mut buffer = vec![0_u8; 4096];
        // SAFETY: buffer exposes its writable allocation to recv.
        let received = unsafe {
            libc::recv(
                self.0,
                buffer.as_mut_ptr().cast::<libc::c_void>(),
                buffer.len(),
                0,
            )
        };
        if received < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        buffer.truncate(received as usize);
        Ok(Some(buffer))
    }
}

impl Drop for MonitorSocket {
    fn drop(&mut self) {
        // SAFETY: this type uniquely owns the descriptor.
        unsafe { libc::close(self.0) };
    }
}

fn data_header(
    subtype: u8,
    target: [u8; 6],
    source: [u8; 6],
    bssid: [u8; 6],
    from_ds: bool,
    to_ds: bool,
) -> Vec<u8> {
    let mut frame_control = 2_u16 << 2;
    frame_control |= u16::from(subtype) << 4;
    frame_control |= u16::from(to_ds) << 8;
    frame_control |= u16::from(from_ds) << 9;
    frame_control |= 1 << 14;
    let mut output = Vec::with_capacity(if subtype == 8 { 26 } else { 24 });
    output.extend_from_slice(&frame_control.to_le_bytes());
    output.extend_from_slice(&0_u16.to_le_bytes());
    output.extend_from_slice(&target);
    output.extend_from_slice(&source);
    output.extend_from_slice(&bssid);
    output.extend_from_slice(&0_u16.to_le_bytes());
    if subtype == 8 {
        output.extend_from_slice(&0_u16.to_le_bytes());
    }
    output
}

fn ccmp_nonce(priority: u8, source: [u8; 6], packet_number: u64) -> [u8; 13] {
    let mut nonce = [0_u8; 13];
    nonce[0] = priority;
    nonce[1..7].copy_from_slice(&source);
    nonce[7..].copy_from_slice(&packet_number.to_be_bytes()[2..]);
    nonce
}

fn ccmp_aad(
    frame: &[u8],
    subtype: u8,
    from_ds: bool,
    to_ds: bool,
) -> Result<Vec<u8>, Box<dyn Error>> {
    if frame.len() < 24 {
        return Err("data frame header is truncated".into());
    }
    let mut frame_control = 2_u16 << 2;
    frame_control |= u16::from(subtype) << 4;
    frame_control |= u16::from(to_ds) << 8;
    frame_control |= u16::from(from_ds) << 9;
    frame_control |= 1 << 14;
    let mut aad = Vec::with_capacity(if subtype == 8 { 24 } else { 22 });
    aad.extend_from_slice(&frame_control.to_le_bytes());
    aad.extend_from_slice(&frame[4..22]);
    aad.extend_from_slice(&[0; 2]);
    if subtype == 8 {
        let qos = u16::from_le_bytes(frame[24..26].try_into()?) & 0x000f;
        aad.extend_from_slice(&qos.to_le_bytes());
    }
    Ok(aad)
}

fn encrypt_data_frame(
    key: &[u8; 16],
    source: [u8; 6],
    target: [u8; 6],
    subtype: u8,
    key_id: u8,
    packet_number: u64,
    payload: &[u8],
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = data_header(subtype, target, source, source, true, false);
    let aad = ccmp_aad(&frame, subtype, true, false)?;
    let nonce = ccmp_nonce(0, source, packet_number);
    let cipher = AesCcm::new_from_slice(key).map_err(|_| "invalid CCMP key")?;
    let mut encrypted = payload.to_vec();
    let tag = cipher
        .encrypt_in_place_detached((&nonce).into(), &aad, &mut encrypted)
        .map_err(|_| "CCMP encryption failed")?;

    frame.extend_from_slice(&(packet_number as u16).to_le_bytes());
    let extra = 0x2000_u16 | (u16::from(key_id) << 14);
    frame.extend_from_slice(&extra.to_le_bytes());
    frame.extend_from_slice(&((packet_number >> 16) as u32).to_le_bytes());
    frame.extend_from_slice(&encrypted);
    frame.extend_from_slice(&tag);
    Ok(frame)
}

fn decrypt_data_frame(
    key: &[u8; 16],
    packet: &[u8],
    expected_source: [u8; 6],
) -> Result<Vec<u8>, Box<dyn Error>> {
    if packet.len() < 4 {
        return Err("radiotap frame is truncated".into());
    }
    let radiotap_length = usize::from(u16::from_le_bytes(packet[2..4].try_into()?));
    let frame = packet
        .get(radiotap_length..)
        .ok_or("radiotap length exceeds packet")?;
    if frame.len() < 24 || frame[10..16] != expected_source {
        return Err("frame is not from the expected participant".into());
    }
    let control = u16::from_le_bytes(frame[..2].try_into()?);
    if (control >> 2) & 3 != 2 || control & (1 << 14) == 0 {
        return Err("frame is not protected data".into());
    }
    let subtype = ((control >> 4) & 0x0f) as u8;
    if !matches!(subtype, 0 | 8) {
        return Err("data subtype is unsupported".into());
    }
    let from_ds = control & (1 << 9) != 0;
    let to_ds = control & (1 << 8) != 0;
    let header_length = if subtype == 8 { 26 } else { 24 };
    if frame.len() < header_length + 8 + 8 {
        return Err("protected data frame is truncated".into());
    }
    let protected_payload = &frame[header_length..];
    if protected_payload.starts_with(&[0xaa, 0xaa, 0x03]) {
        return Ok(protected_payload.to_vec());
    }
    if protected_payload.len() >= 11 && protected_payload[8..11] == [0xaa, 0xaa, 0x03] {
        return Ok(protected_payload[8..].to_vec());
    }
    let ccmp = &frame[header_length..header_length + 8];
    let packet_number = u64::from(u16::from_le_bytes(ccmp[..2].try_into()?))
        | (u64::from(u32::from_le_bytes(ccmp[4..8].try_into()?)) << 16);
    let priority = if subtype == 8 { frame[24] & 0x0f } else { 0 };
    let source: [u8; 6] = frame[10..16].try_into()?;
    let nonce = ccmp_nonce(priority, source, packet_number);
    let aad = ccmp_aad(frame, subtype, from_ds, to_ds)?;
    let cipher = AesCcm::new_from_slice(key).map_err(|_| "invalid CCMP key")?;

    let encrypted_and_tag = &frame[header_length + 8..];
    for trim_fcs in [true, false] {
        let end = if trim_fcs {
            match encrypted_and_tag.len().checked_sub(4) {
                Some(value) => value,
                None => continue,
            }
        } else {
            encrypted_and_tag.len()
        };
        if end < 8 {
            continue;
        }
        let mut plaintext = encrypted_and_tag[..end - 8].to_vec();
        let tag = &encrypted_and_tag[end - 8..end];
        if cipher
            .decrypt_in_place_detached((&nonce).into(), &aad, &mut plaintext, tag.into())
            .is_ok()
        {
            return Ok(plaintext);
        }
    }
    Err("CCMP authentication failed".into())
}

fn snap(protocol: u16, payload: &[u8]) -> Vec<u8> {
    let mut output = Vec::with_capacity(8 + payload.len());
    output.extend_from_slice(&[0xaa, 0xaa, 0x03, 0, 0, 0]);
    output.extend_from_slice(&protocol.to_be_bytes());
    output.extend_from_slice(payload);
    output
}

fn arp_request(source: [u8; 6]) -> Vec<u8> {
    let mut output = Vec::with_capacity(28);
    output.extend_from_slice(&1_u16.to_be_bytes());
    output.extend_from_slice(&0x0800_u16.to_be_bytes());
    output.extend_from_slice(&[6, 4]);
    output.extend_from_slice(&1_u16.to_be_bytes());
    output.extend_from_slice(&source);
    output.extend_from_slice(&HOST_IP);
    output.extend_from_slice(&[0; 6]);
    output.extend_from_slice(&CLIENT_IP);
    output
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum = 0_u32;
    for chunk in data.chunks(2) {
        let value = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from(chunk[0]) << 8
        };
        sum += u32::from(value);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn udp_packet(payload: &[u8], ip_id: u16) -> Result<Vec<u8>, Box<dyn Error>> {
    let udp_length = u16::try_from(
        8_usize
            .checked_add(payload.len())
            .ok_or("UDP length overflow")?,
    )?;
    let mut udp = Vec::with_capacity(usize::from(udp_length));
    udp.extend_from_slice(&5001_u16.to_be_bytes());
    udp.extend_from_slice(&5001_u16.to_be_bytes());
    udp.extend_from_slice(&udp_length.to_be_bytes());
    udp.extend_from_slice(&0_u16.to_be_bytes());
    udp.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + udp.len());
    pseudo.extend_from_slice(&HOST_IP);
    pseudo.extend_from_slice(&CLIENT_IP);
    pseudo.extend_from_slice(&[0, 17]);
    pseudo.extend_from_slice(&udp_length.to_be_bytes());
    pseudo.extend_from_slice(&udp);
    let udp_checksum = checksum(&pseudo);
    udp[6..8].copy_from_slice(&udp_checksum.to_be_bytes());

    let total_length = u16::try_from(
        20_usize
            .checked_add(udp.len())
            .ok_or("IP length overflow")?,
    )?;
    let mut ip = vec![0_u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_length.to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[8] = 64;
    ip[9] = 17;
    ip[12..16].copy_from_slice(&HOST_IP);
    ip[16..20].copy_from_slice(&CLIENT_IP);
    let ip_checksum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    ip.extend_from_slice(&udp);
    Ok(ip)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TcpSegment {
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
}

fn tcp_packet(
    source_port: u16,
    destination_port: u16,
    sequence: u32,
    acknowledgement: u32,
    flags: u8,
    ip_id: u16,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let tcp_length = 20_u16;
    let mut tcp = vec![0_u8; usize::from(tcp_length)];
    tcp[0..2].copy_from_slice(&source_port.to_be_bytes());
    tcp[2..4].copy_from_slice(&destination_port.to_be_bytes());
    tcp[4..8].copy_from_slice(&sequence.to_be_bytes());
    tcp[8..12].copy_from_slice(&acknowledgement.to_be_bytes());
    tcp[12] = 5 << 4;
    tcp[13] = flags;
    tcp[14..16].copy_from_slice(&u16::MAX.to_be_bytes());

    let mut pseudo = Vec::with_capacity(12 + tcp.len());
    pseudo.extend_from_slice(&HOST_IP);
    pseudo.extend_from_slice(&CLIENT_IP);
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&tcp_length.to_be_bytes());
    pseudo.extend_from_slice(&tcp);
    let tcp_checksum = checksum(&pseudo);
    tcp[16..18].copy_from_slice(&tcp_checksum.to_be_bytes());

    let total_length = 20_u16 + tcp_length;
    let mut ip = vec![0_u8; 20];
    ip[0] = 0x45;
    ip[2..4].copy_from_slice(&total_length.to_be_bytes());
    ip[4..6].copy_from_slice(&ip_id.to_be_bytes());
    ip[6..8].copy_from_slice(&0x4000_u16.to_be_bytes());
    ip[8] = 64;
    ip[9] = 6;
    ip[12..16].copy_from_slice(&HOST_IP);
    ip[16..20].copy_from_slice(&CLIENT_IP);
    let ip_checksum = checksum(&ip);
    ip[10..12].copy_from_slice(&ip_checksum.to_be_bytes());
    ip.extend_from_slice(&tcp);
    Ok(ip)
}

enum ParticipantPacket {
    ArpReply,
    UdpEcho,
    Tcp(TcpSegment),
    Other,
}

fn classify_payload(payload: &[u8]) -> ParticipantPacket {
    if payload.len() < 8 || payload[..3] != [0xaa, 0xaa, 0x03] {
        return ParticipantPacket::Other;
    }
    let protocol = u16::from_be_bytes([payload[6], payload[7]]);
    let body = &payload[8..];
    if protocol == 0x0806 && body.len() >= 28 {
        let operation = u16::from_be_bytes([body[6], body[7]]);
        if operation == 2 && body[24..28] == HOST_IP {
            return ParticipantPacket::ArpReply;
        }
    }
    if protocol == 0x0800 && body.len() >= 28 {
        let header_length = usize::from(body[0] & 0x0f) * 4;
        if body[9] == 17 && body.len() >= header_length + 8 {
            let udp = &body[header_length..];
            let source_port = u16::from_be_bytes([udp[0], udp[1]]);
            let destination_port = u16::from_be_bytes([udp[2], udp[3]]);
            if source_port == 5001 && destination_port == 5001 {
                return ParticipantPacket::UdpEcho;
            }
        }
        if body[9] == 6 && body.len() >= header_length + 20 {
            let tcp = &body[header_length..];
            return ParticipantPacket::Tcp(TcpSegment {
                source_port: u16::from_be_bytes([tcp[0], tcp[1]]),
                destination_port: u16::from_be_bytes([tcp[2], tcp[3]]),
                sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
                acknowledgement: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
                flags: tcp[13],
            });
        }
    }
    ParticipantPacket::Other
}

fn run_handshake(
    interface: &str,
    key: [u8; 16],
    host: [u8; 6],
    client: [u8; 6],
) -> Result<(), Box<dyn Error>> {
    let socket = MonitorSocket::bind(interface)?;
    thread::sleep(Duration::from_millis(150));
    let arp = encrypt_data_frame(
        &key,
        host,
        BROADCAST,
        0,
        1,
        1,
        &snap(0x0806, &arp_request(host)),
    )?;
    socket.send(&arp)?;
    println!("arp-request-sent peer={}", hex::encode(client));

    let deadline = Instant::now() + Duration::from_secs(6);
    let mut sent_udp = false;
    let mut udp_complete = false;
    while Instant::now() < deadline {
        let Some(packet) = socket.receive(Duration::from_millis(500))? else {
            continue;
        };
        let payload = match decrypt_data_frame(&key, &packet, client) {
            Ok(value) => value,
            Err(_) => continue,
        };
        match classify_payload(&payload) {
            ParticipantPacket::ArpReply if !sent_udp => {
                println!("arp-reply-received peer={}", hex::encode(client));
                let udp = encrypt_data_frame(
                    &key,
                    host,
                    client,
                    8,
                    0,
                    2,
                    &snap(0x0800, &udp_packet(&UDP_TRIGGER, 1)?),
                )?;
                socket.send(&udp)?;
                sent_udp = true;
                println!("udp-trigger-sent peer={}", hex::encode(client));
            }
            ParticipantPacket::UdpEcho => {
                let packet_number = if sent_udp { 3 } else { 2 };
                let udp = encrypt_data_frame(
                    &key,
                    host,
                    client,
                    8,
                    0,
                    packet_number,
                    &snap(0x0800, &udp_packet(&UDP_TRIGGER, 2)?),
                )?;
                socket.send(&udp)?;
                println!("udp-handshake-complete peer={}", hex::encode(client));
                udp_complete = true;
                break;
            }
            _ => {}
        }
    }
    if !udp_complete {
        return Err("monitor UDP handshake timed out".into());
    }

    let outgoing_port = 49_200;
    let outgoing_isn = 0x1234_5678_u32;
    let incoming_isn = 0x8765_4321_u32;
    let syn = encrypt_data_frame(
        &key,
        host,
        client,
        8,
        0,
        4,
        &snap(
            0x0800,
            &tcp_packet(outgoing_port, 5002, outgoing_isn, 0, 0x02, 3)?,
        ),
    )?;
    socket.send(&syn)?;
    println!("tcp-outgoing-syn-sent peer={}", hex::encode(client));

    let tcp_deadline = Instant::now() + Duration::from_secs(6);
    let mut outgoing_peer_sequence = None;
    let mut incoming_syn = None;
    while Instant::now() < tcp_deadline && outgoing_peer_sequence.is_none() {
        let Some(packet) = socket.receive(Duration::from_millis(500))? else {
            continue;
        };
        let payload = match decrypt_data_frame(&key, &packet, client) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if let ParticipantPacket::Tcp(segment) = classify_payload(&payload) {
            if segment.source_port == 5002
                && segment.destination_port == outgoing_port
                && segment.flags & 0x12 == 0x12
            {
                outgoing_peer_sequence = Some(segment.sequence);
            } else if segment.destination_port == 5002 && segment.flags & 0x02 != 0 {
                incoming_syn = Some(segment);
            }
        }
    }
    let peer_sequence = outgoing_peer_sequence.ok_or("outgoing TCP SYN-ACK timed out")?;
    let ack = encrypt_data_frame(
        &key,
        host,
        client,
        8,
        0,
        5,
        &snap(
            0x0800,
            &tcp_packet(
                outgoing_port,
                5002,
                outgoing_isn.wrapping_add(1),
                peer_sequence.wrapping_add(1),
                0x10,
                4,
            )?,
        ),
    )?;
    socket.send(&ack)?;
    println!(
        "tcp-outgoing-handshake-complete peer={}",
        hex::encode(client)
    );

    while Instant::now() < tcp_deadline && incoming_syn.is_none() {
        let Some(packet) = socket.receive(Duration::from_millis(500))? else {
            continue;
        };
        let payload = match decrypt_data_frame(&key, &packet, client) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if let ParticipantPacket::Tcp(segment) = classify_payload(&payload) {
            if segment.destination_port == 5002 && segment.flags & 0x02 != 0 {
                incoming_syn = Some(segment);
            }
        }
    }
    let incoming = incoming_syn.ok_or("incoming TCP SYN timed out")?;
    let syn_ack = encrypt_data_frame(
        &key,
        host,
        client,
        8,
        0,
        6,
        &snap(
            0x0800,
            &tcp_packet(
                5002,
                incoming.source_port,
                incoming_isn,
                incoming.sequence.wrapping_add(1),
                0x12,
                5,
            )?,
        ),
    )?;
    socket.send(&syn_ack)?;
    println!("tcp-incoming-syn-ack-sent peer={}", hex::encode(client));

    while Instant::now() < tcp_deadline {
        let Some(packet) = socket.receive(Duration::from_millis(500))? else {
            continue;
        };
        let payload = match decrypt_data_frame(&key, &packet, client) {
            Ok(value) => value,
            Err(_) => continue,
        };
        if let ParticipantPacket::Tcp(segment) = classify_payload(&payload) {
            if segment.source_port == incoming.source_port
                && segment.destination_port == 5002
                && segment.flags & 0x10 != 0
                && segment.acknowledgement == incoming_isn.wrapping_add(1)
            {
                println!(
                    "tcp-incoming-handshake-complete peer={}",
                    hex::encode(client)
                );
                return Ok(());
            }
        }
    }
    Err("incoming TCP ACK timed out".into())
}

pub fn start_udp_handshake(
    interface: String,
    key: [u8; 16],
    host: [u8; 6],
    client: [u8; 6],
) -> Result<(), Box<dyn Error>> {
    thread::Builder::new()
        .name("ldn-data-handshake".to_owned())
        .spawn(move || {
            if let Err(error) = run_handshake(&interface, key, host, client) {
                eprintln!("udp-handshake-failed: {error}");
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::Digest;

    #[test]
    fn ccmp_frame_round_trip() -> Result<(), Box<dyn Error>> {
        let key = [0x44; 16];
        let source = [1, 2, 3, 4, 5, 6];
        let target = [6, 5, 4, 3, 2, 1];
        let payload = snap(0x0806, &arp_request(source));
        let frame = encrypt_data_frame(&key, source, target, 8, 0, 9, &payload)?;
        let mut packet = RADIOTAP_EMPTY.to_vec();
        packet.extend_from_slice(&frame);
        assert_eq!(decrypt_data_frame(&key, &packet, source)?, payload);
        Ok(())
    }

    #[test]
    fn accepts_driver_decrypted_frame_with_ccmp_header() -> Result<(), Box<dyn Error>> {
        let key = [0x44; 16];
        let source = [1, 2, 3, 4, 5, 6];
        let payload = snap(0x0800, &udp_packet(&UDP_TRIGGER, 3)?);
        let mut frame = data_header(8, [6, 5, 4, 3, 2, 1], source, [9; 6], false, true);
        frame.extend_from_slice(&[1, 0, 0, 0x20, 0, 0, 0, 0]);
        frame.extend_from_slice(&payload);
        frame.extend_from_slice(&[0; 12]);
        let mut packet = RADIOTAP_EMPTY.to_vec();
        packet.extend_from_slice(&frame);
        let decoded = decrypt_data_frame(&key, &packet, source)?;
        assert!(decoded.starts_with(&payload));
        Ok(())
    }

    #[test]
    fn udp_packet_has_valid_checksums() -> Result<(), Box<dyn Error>> {
        let packet = udp_packet(&UDP_TRIGGER, 7)?;
        assert_eq!(packet.len(), 32);
        assert_eq!(checksum(&packet[..20]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&HOST_IP);
        pseudo.extend_from_slice(&CLIENT_IP);
        pseudo.extend_from_slice(&[0, 17, 0, 12]);
        pseudo.extend_from_slice(&packet[20..]);
        assert_eq!(checksum(&pseudo), 0);
        Ok(())
    }

    #[test]
    fn tcp_syn_has_valid_checksums_and_fields() -> Result<(), Box<dyn Error>> {
        let packet = tcp_packet(49_200, 5002, 0x1234_5678, 0, 0x02, 3)?;
        assert_eq!(packet.len(), 40);
        assert_eq!(checksum(&packet[..20]), 0);
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&HOST_IP);
        pseudo.extend_from_slice(&CLIENT_IP);
        pseudo.extend_from_slice(&[0, 6, 0, 20]);
        pseudo.extend_from_slice(&packet[20..]);
        assert_eq!(checksum(&pseudo), 0);
        match classify_payload(&snap(0x0800, &packet)) {
            ParticipantPacket::Tcp(segment) => {
                assert_eq!(segment.source_port, 49_200);
                assert_eq!(segment.destination_port, 5002);
                assert_eq!(segment.sequence, 0x1234_5678);
                assert_eq!(segment.flags, 0x02);
            }
            _ => return Err("TCP SYN was not classified".into()),
        }
        Ok(())
    }

    #[test]
    fn udp_trigger_matches_independent_python_vector() -> Result<(), Box<dyn Error>> {
        let key: [u8; 16] = hex::decode("ca51fc177fdf2e7d0a1fcf867e081351")?
            .as_slice()
            .try_into()?;
        let frame = encrypt_data_frame(
            &key,
            [1, 2, 3, 4, 5, 6],
            [6, 5, 4, 3, 2, 1],
            8,
            0,
            2,
            &snap(0x0800, &udp_packet(&UDP_TRIGGER, 1)?),
        )?;
        assert_eq!(
            hex::encode(sha2::Sha256::digest(&frame)),
            "3c38c3bfbcc770d483bb0b31ff35576d2b9983f82b19a72e4244f0e8d087e977"
        );
        Ok(())
    }
}
