use std::collections::BTreeSet;
use std::error::Error;
use std::ffi::CString;
use std::mem;
use std::os::fd::RawFd;
use std::path::PathBuf;

use crate::advertisement::GuestAdvertisement;
use crate::authentication;
use crate::dataplane;
use crate::wlan::{self, ManagementFrame};

const NETLINK_GENERIC: i32 = 16;
const GENL_ID_CTRL: u16 = 0x10;
const CTRL_CMD_GETFAMILY: u8 = 3;
const CTRL_ATTR_FAMILY_ID: u16 = 1;
const CTRL_ATTR_FAMILY_NAME: u16 = 2;
const NLMSG_ERROR: u16 = 2;
const NLM_F_REQUEST: u16 = 1;
const NLM_F_ACK: u16 = 4;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLA_F_NESTED: u16 = 0x8000;

const CMD_SET_KEY: u8 = 10;
const CMD_NEW_KEY: u8 = 11;
const CMD_START_AP: u8 = 15;
const CMD_STOP_AP: u8 = 16;
const CMD_SET_STATION: u8 = 18;
const CMD_NEW_STATION: u8 = 19;
const CMD_DEL_STATION: u8 = 20;
const CMD_REGISTER_FRAME: u8 = 58;
const CMD_FRAME: u8 = 59;
const CMD_CONTROL_PORT_FRAME: u8 = 129;

const ATTR_IFINDEX: u16 = 3;
const ATTR_MAC: u16 = 6;
const ATTR_BEACON_INTERVAL: u16 = 12;
const ATTR_DTIM_PERIOD: u16 = 13;
const ATTR_BEACON_HEAD: u16 = 14;
const ATTR_BEACON_TAIL: u16 = 15;
const ATTR_STA_AID: u16 = 16;
const ATTR_STA_LISTEN_INTERVAL: u16 = 18;
const ATTR_STA_SUPPORTED_RATES: u16 = 19;
const ATTR_HT_CAPABILITY: u16 = 31;
const ATTR_WIPHY_FREQ: u16 = 38;
const ATTR_FRAME: u16 = 51;
const ATTR_SSID: u16 = 52;
const ATTR_STA_FLAGS2: u16 = 67;
const ATTR_CONTROL_PORT: u16 = 68;
const ATTR_KEY: u16 = 80;
const ATTR_FRAME_MATCH: u16 = 91;
const ATTR_FRAME_TYPE: u16 = 101;
const ATTR_CONTROL_PORT_ETHERTYPE: u16 = 102;
const ATTR_KEY_DEFAULT_TYPES: u16 = 110;
const ATTR_HIDDEN_SSID: u16 = 126;
const ATTR_STA_CAPABILITY: u16 = 171;
const ATTR_STA_EXT_CAPABILITY: u16 = 172;
const ATTR_STA_SUPPORTED_CHANNELS: u16 = 189;
const ATTR_SOCKET_OWNER: u16 = 204;
const ATTR_CONTROL_PORT_OVER_NL80211: u16 = 264;

const KEY_DATA: u16 = 1;
const KEY_IDX: u16 = 2;
const KEY_CIPHER: u16 = 3;
const KEY_DEFAULT: u16 = 5;
const KEY_DEFAULT_TYPES: u16 = 8;
const KEY_DEFAULT_TYPE_MULTICAST: u16 = 2;
const CIPHER_CCMP: u32 = 0x000f_ac04;
const STA_AUTHORIZED: u32 = 1 << 1;
const STA_WME: u32 = 1 << 3;

#[derive(Clone)]
struct Attribute {
    kind: u16,
    value: Vec<u8>,
}

impl Attribute {
    fn bytes(kind: u16, value: &[u8]) -> Self {
        Self {
            kind,
            value: value.to_vec(),
        }
    }

    fn flag(kind: u16) -> Self {
        Self::bytes(kind, &[])
    }

    fn u8(kind: u16, value: u8) -> Self {
        Self::bytes(kind, &[value])
    }

    fn u16(kind: u16, value: u16) -> Self {
        Self::bytes(kind, &value.to_ne_bytes())
    }

    fn u32(kind: u16, value: u32) -> Self {
        Self::bytes(kind, &value.to_ne_bytes())
    }

    fn nested(kind: u16, attributes: &[Self]) -> Result<Self, Box<dyn Error>> {
        Ok(Self::bytes(
            kind | NLA_F_NESTED,
            &encode_attributes(attributes)?,
        ))
    }
}

fn align4(length: usize) -> usize {
    (length + 3) & !3
}

fn encode_attributes(attributes: &[Attribute]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut output = Vec::new();
    for attribute in attributes {
        let length = 4_usize
            .checked_add(attribute.value.len())
            .ok_or("netlink attribute length overflow")?;
        let encoded_length = u16::try_from(length).map_err(|_| "netlink attribute is too large")?;
        output.extend_from_slice(&encoded_length.to_ne_bytes());
        output.extend_from_slice(&attribute.kind.to_ne_bytes());
        output.extend_from_slice(&attribute.value);
        output.resize(output.len() + align4(length) - length, 0);
    }
    Ok(output)
}

fn decode_attributes(data: &[u8]) -> Result<Vec<(u16, &[u8])>, Box<dyn Error>> {
    let mut output = Vec::new();
    let mut offset = 0;
    while offset + 4 <= data.len() {
        let length = usize::from(u16::from_ne_bytes([data[offset], data[offset + 1]]));
        let kind = u16::from_ne_bytes([data[offset + 2], data[offset + 3]]) & !NLA_F_NESTED;
        if length < 4 || offset + length > data.len() {
            return Err("invalid netlink attribute length".into());
        }
        output.push((kind, &data[offset + 4..offset + length]));
        offset += align4(length);
    }
    Ok(output)
}

fn attribute<'a>(attributes: &'a [(u16, &'a [u8])], kind: u16) -> Option<&'a [u8]> {
    attributes
        .iter()
        .find_map(|(candidate, value)| (*candidate == kind).then_some(*value))
}

pub struct AccessPoint {
    socket: RawFd,
    family: u16,
    sequence: u32,
    ifindex: u32,
    monitor_interface: String,
    address: [u8; 6],
    ssid: Vec<u8>,
    network_ssid: [u8; 16],
    server_random: [u8; 16],
    challenge: u64,
    participant_state_path: PathBuf,
    channel: u8,
    data_key: [u8; 16],
    stations: BTreeSet<[u8; 6]>,
    handshakes: BTreeSet<[u8; 6]>,
    started: bool,
}

impl AccessPoint {
    pub fn open(
        interface: &str,
        monitor_interface: &str,
        address: [u8; 6],
        ssid: Vec<u8>,
        network_ssid: [u8; 16],
        server_random: [u8; 16],
        challenge: u64,
        participant_state_path: PathBuf,
        channel: u8,
        data_key: [u8; 16],
    ) -> Result<Self, Box<dyn Error>> {
        let interface_name = CString::new(interface)?;
        // SAFETY: interface_name is a valid NUL-terminated C string.
        let ifindex = unsafe { libc::if_nametoindex(interface_name.as_ptr()) };
        if ifindex == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: socket receives constant Linux netlink parameters.
        let socket = unsafe { libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, NETLINK_GENERIC) };
        if socket < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        // SAFETY: zero is a valid initial representation for sockaddr_nl.
        let mut local: libc::sockaddr_nl = unsafe { mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as u16;
        local.nl_pid = 0;
        local.nl_groups = 0;
        // SAFETY: local points to an initialized sockaddr_nl.
        let bound = unsafe {
            libc::bind(
                socket,
                (&raw const local).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if bound < 0 {
            let error = std::io::Error::last_os_error();
            // SAFETY: socket is owned here.
            unsafe { libc::close(socket) };
            return Err(error.into());
        }
        let mut access_point = Self {
            socket,
            family: GENL_ID_CTRL,
            sequence: 0,
            ifindex,
            monitor_interface: monitor_interface.to_owned(),
            address,
            ssid,
            network_ssid,
            server_random,
            challenge,
            participant_state_path,
            channel,
            data_key,
            stations: BTreeSet::new(),
            handshakes: BTreeSet::new(),
            started: false,
        };
        access_point.family = access_point.resolve_family("nl80211")?;
        Ok(access_point)
    }

    fn send_message(
        &mut self,
        family: u16,
        command: u8,
        flags: u16,
        attributes: &[Attribute],
    ) -> Result<u32, Box<dyn Error>> {
        self.sequence = self.sequence.wrapping_add(1);
        let attributes = encode_attributes(attributes)?;
        let length = 16_usize
            .checked_add(4)
            .and_then(|value| value.checked_add(attributes.len()))
            .ok_or("netlink message length overflow")?;
        let mut message = Vec::with_capacity(length);
        message.extend_from_slice(&u32::try_from(length)?.to_ne_bytes());
        message.extend_from_slice(&family.to_ne_bytes());
        message.extend_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        message.extend_from_slice(&self.sequence.to_ne_bytes());
        message.extend_from_slice(&0_u32.to_ne_bytes());
        message.extend_from_slice(&[command, 1, 0, 0]);
        message.extend_from_slice(&attributes);

        // SAFETY: zero is a valid initial representation for sockaddr_nl.
        let mut kernel: libc::sockaddr_nl = unsafe { mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as u16;
        // SAFETY: message and kernel are initialized for the duration of sendto.
        let sent = unsafe {
            libc::sendto(
                self.socket,
                message.as_ptr().cast::<libc::c_void>(),
                message.len(),
                0,
                (&raw const kernel).cast::<libc::sockaddr>(),
                mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if sent as usize != message.len() {
            return Err("short netlink write".into());
        }
        Ok(self.sequence)
    }

    fn receive_datagram(&self) -> Result<Vec<u8>, Box<dyn Error>> {
        let mut buffer = vec![0_u8; 65536];
        // SAFETY: buffer exposes its complete writable allocation to recv.
        let received = unsafe {
            libc::recv(
                self.socket,
                buffer.as_mut_ptr().cast::<libc::c_void>(),
                buffer.len(),
                0,
            )
        };
        if received < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        buffer.truncate(received as usize);
        Ok(buffer)
    }

    fn messages(data: &[u8]) -> Result<Vec<(u16, u32, &[u8])>, Box<dyn Error>> {
        let mut messages = Vec::new();
        let mut offset = 0;
        while offset + 16 <= data.len() {
            let length = u32::from_ne_bytes(data[offset..offset + 4].try_into()?) as usize;
            if length < 16 || offset + length > data.len() {
                return Err("invalid netlink message length".into());
            }
            let kind = u16::from_ne_bytes(data[offset + 4..offset + 6].try_into()?);
            let sequence = u32::from_ne_bytes(data[offset + 8..offset + 12].try_into()?);
            messages.push((kind, sequence, &data[offset + 16..offset + length]));
            offset += align4(length);
        }
        Ok(messages)
    }

    fn wait_for_response(&self, sequence: u32) -> Result<Vec<u8>, Box<dyn Error>> {
        loop {
            let datagram = self.receive_datagram()?;
            for (kind, candidate_sequence, body) in Self::messages(&datagram)? {
                if candidate_sequence != sequence {
                    continue;
                }
                if kind == NLMSG_ERROR {
                    if body.len() < 4 {
                        return Err("truncated netlink error".into());
                    }
                    let error = i32::from_ne_bytes(body[..4].try_into()?);
                    if error == 0 {
                        return Ok(Vec::new());
                    }
                    return Err(std::io::Error::from_raw_os_error(-error).into());
                }
                return Ok(body.to_vec());
            }
        }
    }

    fn request(
        &mut self,
        command: u8,
        attributes: &[Attribute],
    ) -> Result<Vec<u8>, Box<dyn Error>> {
        let sequence = self.send_message(self.family, command, NLM_F_ACK, attributes)?;
        self.wait_for_response(sequence)
    }

    fn resolve_family(&mut self, name: &str) -> Result<u16, Box<dyn Error>> {
        let mut encoded_name = name.as_bytes().to_vec();
        encoded_name.push(0);
        let sequence = self.send_message(
            GENL_ID_CTRL,
            CTRL_CMD_GETFAMILY,
            0,
            &[Attribute::bytes(CTRL_ATTR_FAMILY_NAME, &encoded_name)],
        )?;
        let body = self.wait_for_response(sequence)?;
        if body.len() < 4 {
            return Err("truncated generic netlink family response".into());
        }
        let attributes = decode_attributes(&body[4..])?;
        let family = attribute(&attributes, CTRL_ATTR_FAMILY_ID)
            .ok_or("generic netlink family response omitted its id")?;
        if family.len() != 2 {
            return Err("generic netlink family id has wrong size".into());
        }
        Ok(u16::from_ne_bytes(family.try_into()?))
    }

    pub fn start(&mut self) -> Result<(), Box<dyn Error>> {
        let head = wlan::beacon_head(self.address);
        let tail = wlan::beacon_tail(self.channel)?;
        let address = self.address;
        let ssid = self.ssid.clone();
        let ifindex = self.ifindex;
        self.request(
            CMD_START_AP,
            &[
                Attribute::u32(ATTR_IFINDEX, ifindex),
                Attribute::bytes(ATTR_SSID, &ssid),
                Attribute::bytes(ATTR_MAC, &address),
                Attribute::u32(ATTR_WIPHY_FREQ, 2437),
                Attribute::bytes(ATTR_BEACON_HEAD, &head),
                Attribute::bytes(ATTR_BEACON_TAIL, &tail),
                Attribute::u32(ATTR_BEACON_INTERVAL, 100),
                Attribute::u32(ATTR_DTIM_PERIOD, 3),
                Attribute::u32(ATTR_HIDDEN_SSID, 2),
                Attribute::flag(ATTR_CONTROL_PORT),
                Attribute::u16(ATTR_CONTROL_PORT_ETHERTYPE, 0x88b7),
                Attribute::flag(ATTR_CONTROL_PORT_OVER_NL80211),
                Attribute::flag(ATTR_SOCKET_OWNER),
            ],
        )?;
        self.started = true;
        self.install_group_key()?;
        for subtype in [0_u16, 4, 10, 11, 12] {
            self.request(
                CMD_REGISTER_FRAME,
                &[
                    Attribute::u32(ATTR_IFINDEX, self.ifindex),
                    Attribute::u16(ATTR_FRAME_TYPE, subtype << 4),
                    Attribute::bytes(ATTR_FRAME_MATCH, &[]),
                ],
            )?;
        }
        Ok(())
    }

    fn key_attribute(&self, index: u8) -> Result<Attribute, Box<dyn Error>> {
        Attribute::nested(
            ATTR_KEY,
            &[
                Attribute::u8(KEY_IDX, index),
                Attribute::bytes(KEY_DATA, &self.data_key),
                Attribute::u32(KEY_CIPHER, CIPHER_CCMP),
            ],
        )
    }

    fn install_group_key(&mut self) -> Result<(), Box<dyn Error>> {
        self.request(
            CMD_NEW_KEY,
            &[
                Attribute::u32(ATTR_IFINDEX, self.ifindex),
                self.key_attribute(1)?,
            ],
        )?;
        let default_types = Attribute::nested(
            KEY_DEFAULT_TYPES,
            &[Attribute::flag(KEY_DEFAULT_TYPE_MULTICAST)],
        )?;
        let key = Attribute::nested(
            ATTR_KEY,
            &[
                Attribute::u8(KEY_IDX, 1),
                Attribute::flag(KEY_DEFAULT),
                default_types,
            ],
        )?;
        self.request(
            CMD_SET_KEY,
            &[Attribute::u32(ATTR_IFINDEX, self.ifindex), key],
        )?;
        Ok(())
    }

    fn send_frame(&mut self, frame: &[u8]) -> Result<(), Box<dyn Error>> {
        self.request(
            CMD_FRAME,
            &[
                Attribute::u32(ATTR_IFINDEX, self.ifindex),
                Attribute::bytes(ATTR_FRAME, frame),
            ],
        )?;
        Ok(())
    }

    fn send_control_port_frame(
        &mut self,
        target: [u8; 6],
        frame: &[u8],
    ) -> Result<(), Box<dyn Error>> {
        self.request(
            CMD_CONTROL_PORT_FRAME,
            &[
                Attribute::u32(ATTR_IFINDEX, self.ifindex),
                Attribute::bytes(ATTR_MAC, &target),
                Attribute::bytes(ATTR_FRAME, frame),
                Attribute::u16(ATTR_CONTROL_PORT_ETHERTYPE, 0x88b7),
            ],
        )?;
        Ok(())
    }

    fn associate(
        &mut self,
        source: [u8; 6],
        capability: u16,
        listen_interval: u16,
        elements: &std::collections::BTreeMap<u8, Vec<u8>>,
    ) -> Result<(), Box<dyn Error>> {
        if self.stations.contains(&source) {
            self.send_frame(&wlan::association_response(
                self.address,
                source,
                1,
                self.channel,
            )?)?;
            self.send_frame(&wlan::epigram_frame(self.address, source)?)?;
            println!("station-reassociated {}", hex::encode(source));
            return Ok(());
        }
        let rates = elements
            .get(&wlan::EID_SUPPORTED_RATES)
            .ok_or("association request omitted supported rates")?;
        let mut attributes = vec![
            Attribute::u32(ATTR_IFINDEX, self.ifindex),
            Attribute::bytes(ATTR_MAC, &source),
            Attribute::u32(ATTR_STA_LISTEN_INTERVAL, u32::from(listen_interval)),
            Attribute::bytes(ATTR_STA_SUPPORTED_RATES, rates),
            Attribute::u16(ATTR_STA_CAPABILITY, capability),
            Attribute::u16(ATTR_STA_AID, 1),
        ];
        if let Some(value) = elements.get(&wlan::EID_EXT_CAPABILITY) {
            attributes.push(Attribute::bytes(ATTR_STA_EXT_CAPABILITY, value));
        }
        if let Some(value) = elements.get(&wlan::EID_HT_CAPABILITY) {
            attributes.push(Attribute::bytes(ATTR_HT_CAPABILITY, value));
        }
        if let Some(value) = elements.get(&wlan::EID_SUPPORTED_CHANNELS) {
            attributes.push(Attribute::bytes(ATTR_STA_SUPPORTED_CHANNELS, value));
        }
        self.request(CMD_NEW_STATION, &attributes)?;
        self.request(
            CMD_NEW_KEY,
            &[
                Attribute::u32(ATTR_IFINDEX, self.ifindex),
                Attribute::bytes(ATTR_MAC, &source),
                self.key_attribute(0)?,
            ],
        )?;
        let flags = STA_AUTHORIZED | STA_WME;
        let mut encoded_flags = Vec::with_capacity(8);
        encoded_flags.extend_from_slice(&flags.to_ne_bytes());
        encoded_flags.extend_from_slice(&flags.to_ne_bytes());
        self.request(
            CMD_SET_STATION,
            &[
                Attribute::u32(ATTR_IFINDEX, self.ifindex),
                Attribute::bytes(ATTR_MAC, &source),
                Attribute::bytes(ATTR_STA_FLAGS2, &encoded_flags),
            ],
        )?;
        self.stations.insert(source);
        self.send_frame(&wlan::association_response(
            self.address,
            source,
            1,
            self.channel,
        )?)?;
        self.send_frame(&wlan::epigram_frame(self.address, source)?)?;
        println!("station-associated {}", hex::encode(source));
        Ok(())
    }

    fn disconnect(&mut self, source: [u8; 6]) {
        self.stations.remove(&source);
        self.handshakes.remove(&source);
        let _ = std::fs::remove_file(&self.participant_state_path);
        let _ = self.request(
            CMD_DEL_STATION,
            &[
                Attribute::u32(ATTR_IFINDEX, self.ifindex),
                Attribute::bytes(ATTR_MAC, &source),
            ],
        );
        println!("station-disconnected {}", hex::encode(source));
    }

    pub fn run(&mut self) -> Result<(), Box<dyn Error>> {
        loop {
            let datagram = self.receive_datagram()?;
            for (kind, _sequence, body) in Self::messages(&datagram)? {
                if kind != self.family || body.len() < 4 {
                    continue;
                }
                let command = body[0];
                let attributes = decode_attributes(&body[4..])?;
                if command == CMD_FRAME {
                    let Some(frame) = attribute(&attributes, ATTR_FRAME) else {
                        continue;
                    };
                    match wlan::parse_management_frame(frame)? {
                        ManagementFrame::ProbeRequest { source, ssid }
                            if ssid.as_deref() == Some(self.ssid.as_slice()) =>
                        {
                            self.send_frame(&wlan::probe_response(
                                self.address,
                                source,
                                &self.ssid,
                                self.channel,
                            )?)?;
                        }
                        ManagementFrame::Authentication {
                            source,
                            bssid,
                            algorithm: 0,
                            sequence: 1,
                        } if bssid == self.address => {
                            self.send_frame(&wlan::authentication_response(self.address, source))?;
                        }
                        ManagementFrame::AssociationRequest {
                            source,
                            capability,
                            listen_interval,
                            elements,
                        } if elements.get(&wlan::EID_SSID).map(Vec::as_slice)
                            == Some(self.ssid.as_slice()) =>
                        {
                            self.associate(source, capability, listen_interval, &elements)?;
                        }
                        ManagementFrame::Disconnected { source } => self.disconnect(source),
                        _ => {}
                    }
                } else if command == CMD_CONTROL_PORT_FRAME {
                    if let (Some(mac), Some(frame)) = (
                        attribute(&attributes, ATTR_MAC),
                        attribute(&attributes, ATTR_FRAME),
                    ) {
                        let target: [u8; 6] = match (*mac).try_into() {
                            Ok(value) => value,
                            Err(_) => {
                                eprintln!("ignored control-port frame with malformed MAC");
                                continue;
                            }
                        };
                        match authentication::parse_request(
                            frame,
                            &self.network_ssid,
                            &self.server_random,
                            self.challenge,
                        ) {
                            Ok(request) => {
                                let guest = GuestAdvertisement {
                                    mac_address: target,
                                    name: request.username.clone(),
                                    app_version: request.app_version,
                                    platform: request.platform,
                                };
                                std::fs::write(
                                    &self.participant_state_path,
                                    guest.encode_state()?,
                                )?;
                                let response = authentication::encode_success_response(
                                    &request,
                                    &self.network_ssid,
                                    &self.server_random,
                                    0x434f_4445_5800_0001,
                                )?;
                                println!(
                                    "authentication-request mac={} version={} app-version={} platform={} name={} response-bytes={}",
                                    hex::encode(target),
                                    request.version,
                                    request.app_version,
                                    request.platform,
                                    String::from_utf8_lossy(&request.username),
                                    response.len()
                                );
                                self.send_control_port_frame(target, &response)?;
                                if self.handshakes.insert(target) {
                                    dataplane::start_udp_handshake(
                                        self.monitor_interface.clone(),
                                        self.data_key,
                                        self.address,
                                        target,
                                    )?;
                                }
                            }
                            Err(error) => eprintln!(
                                "ignored invalid authentication request mac={} bytes={}: {error}",
                                hex::encode(target),
                                frame.len()
                            ),
                        }
                    }
                }
            }
        }
    }
}

impl Drop for AccessPoint {
    fn drop(&mut self) {
        if self.started {
            let _ = self.request(CMD_STOP_AP, &[Attribute::u32(ATTR_IFINDEX, self.ifindex)]);
        }
        // SAFETY: this type uniquely owns the descriptor.
        unsafe { libc::close(self.socket) };
    }
}
