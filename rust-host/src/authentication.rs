use sha2::{Digest, Sha256};
use std::error::Error;

use crate::profile::{HOST_PLATFORM, LOCAL_COMMUNICATION_ID, SCENE_ID};

const NINTENDO_OUI: [u8; 3] = [0x00, 0x22, 0xaa];
const AUTHENTICATION_FRAME_TYPE: [u8; 2] = [0x01, 0x02];
const AUTH_FORMAT_PLAIN: u8 = 0;
const AUTH_SUCCESS: u8 = 0;
const CHALLENGE_KEY: [u8; 32] = [
    0xf8, 0x4b, 0x48, 0x7f, 0xb3, 0x72, 0x51, 0xc2, 0x63, 0xbf, 0x11, 0x60, 0x90, 0x36, 0x58, 0x92,
    0x66, 0xaf, 0x70, 0xca, 0x79, 0xb4, 0x4c, 0x93, 0xc7, 0x37, 0x0c, 0x57, 0x69, 0xc0, 0xf6, 0x02,
];

#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticationRequest {
    pub version: u8,
    pub client_random: [u8; 16],
    pub username: Vec<u8>,
    pub app_version: u16,
    pub platform: u8,
    challenge: Option<ChallengeRequest>,
}

#[derive(Debug, PartialEq, Eq)]
struct ChallengeRequest {
    nonce: u64,
    device_id: u64,
    unknown: [u8; 16],
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut block = [0_u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }

    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for index in 0..block.len() {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }

    let mut inner = Sha256::new();
    inner.update(inner_pad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(outer_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn equal_constant_time(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
        == 0
}

fn network_id(ssid: &[u8; 16]) -> [u8; 32] {
    let mut output = [0_u8; 32];
    output[..8].copy_from_slice(&LOCAL_COMMUNICATION_ID.to_le_bytes());
    output[10..12].copy_from_slice(&SCENE_ID.to_le_bytes());
    output[16..].copy_from_slice(ssid);
    output
}

fn parse_challenge(data: &[u8], token: u64) -> Result<ChallengeRequest, Box<dyn Error>> {
    if data.len() != 0x300 {
        return Err("authentication challenge has wrong size".into());
    }
    let body = &data[0x30..];
    let supplied_mac = &data[4..36];
    let expected_mac = hmac_sha256(&CHALLENGE_KEY, body);
    if !equal_constant_time(supplied_mac, &expected_mac) {
        return Err("authentication challenge has wrong HMAC".into());
    }
    let request_token = u64::from_le_bytes(body[8..16].try_into()?);
    if request_token != token {
        return Err("authentication challenge has wrong token".into());
    }
    Ok(ChallengeRequest {
        nonce: u64::from_le_bytes(body[16..24].try_into()?),
        device_id: u64::from_le_bytes(body[24..32].try_into()?),
        unknown: body[32..48].try_into()?,
    })
}

pub fn parse_request(
    data: &[u8],
    expected_ssid: &[u8; 16],
    expected_server_random: &[u8; 16],
    expected_challenge: u64,
) -> Result<AuthenticationRequest, Box<dyn Error>> {
    const OUTER_SIZE: usize = 6;
    const HEADER_SIZE: usize = 0x48;
    if data.len() < OUTER_SIZE + HEADER_SIZE {
        return Err("authentication frame is truncated".into());
    }
    if data[..3] != NINTENDO_OUI || data[3..5] != AUTHENTICATION_FRAME_TYPE {
        return Err("control-port payload is not an authentication frame".into());
    }

    let header = &data[OUTER_SIZE..OUTER_SIZE + HEADER_SIZE];
    let version = header[0];
    if !matches!(version, 2..=4) {
        return Err("authentication version is unsupported".into());
    }
    if header[2] != AUTH_SUCCESS || header[3] != 0 || header[5] != AUTH_FORMAT_PLAIN {
        return Err("authentication request header is invalid".into());
    }
    let payload_size = usize::from(header[1]) | (usize::from(header[4]) << 8);
    if data.len() != OUTER_SIZE + HEADER_SIZE + payload_size {
        return Err("authentication frame has wrong payload size".into());
    }
    if header[8..40] != network_id(expected_ssid) {
        return Err("authentication request has wrong network id".into());
    }
    if header[40..56] != *expected_server_random {
        return Err("authentication request has wrong server random".into());
    }

    let payload = &data[OUTER_SIZE + HEADER_SIZE..];
    let minimum_payload_size = if version >= 3 { 0x64 } else { 0x40 };
    if payload.len() < minimum_payload_size {
        return Err("authentication request payload is truncated".into());
    }
    let challenge = if version >= 3 {
        match payload.get(0x64..) {
            Some([]) => None,
            Some(bytes) => Some(parse_challenge(bytes, expected_challenge)?),
            None => return Err("authentication request payload is truncated".into()),
        }
    } else {
        None
    };

    let username_end = match payload[..32].iter().position(|value| *value == 0) {
        Some(index) => index,
        None => 32,
    };
    Ok(AuthenticationRequest {
        version,
        client_random: header[56..72].try_into()?,
        username: payload[..username_end].to_vec(),
        app_version: u16::from_be_bytes(payload[32..34].try_into()?),
        platform: payload[34],
        challenge,
    })
}

fn encode_challenge_response(request: &ChallengeRequest, host_device_id: u64) -> Vec<u8> {
    let mut body = vec![0_u8; 0xd0];
    body[8..16].copy_from_slice(&request.nonce.to_le_bytes());
    body[16..24].copy_from_slice(&request.device_id.to_le_bytes());
    body[24..32].copy_from_slice(&host_device_id.to_le_bytes());
    body[32..48].copy_from_slice(&request.unknown);

    let mac = hmac_sha256(&CHALLENGE_KEY, &body);
    let mut output = vec![0_u8; 0x30];
    output[4..36].copy_from_slice(&mac);
    output.extend_from_slice(&body);
    output
}

pub fn encode_success_response(
    request: &AuthenticationRequest,
    ssid: &[u8; 16],
    server_random: &[u8; 16],
    host_device_id: u64,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut payload = Vec::new();
    if request.version >= 3 {
        payload.resize(0x84, 0);
        payload[0] = HOST_PLATFORM;
        if let Some(challenge) = &request.challenge {
            payload.extend_from_slice(&encode_challenge_response(challenge, host_device_id));
        }
    }
    let payload_size = u16::try_from(payload.len())?;

    let mut output = Vec::with_capacity(6 + 0x48 + payload.len());
    output.extend_from_slice(&NINTENDO_OUI);
    output.extend_from_slice(&AUTHENTICATION_FRAME_TYPE);
    output.push(0);
    output.push(request.version);
    output.push(payload_size as u8);
    output.push(AUTH_SUCCESS);
    output.push(1);
    output.push((payload_size >> 8) as u8);
    output.push(AUTH_FORMAT_PLAIN);
    output.extend_from_slice(&[0; 2]);
    output.extend_from_slice(&network_id(ssid));
    output.extend_from_slice(server_random);
    output.extend_from_slice(&request.client_random);
    output.extend_from_slice(&payload);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn challenge_request(token: u64) -> Vec<u8> {
        let mut body = vec![0_u8; 0x2d0];
        body[8..16].copy_from_slice(&token.to_le_bytes());
        body[16..24].copy_from_slice(&0x1122_3344_5566_7788_u64.to_le_bytes());
        body[24..32].copy_from_slice(&0x8877_6655_4433_2211_u64.to_le_bytes());
        body[32..48].copy_from_slice(&[0x77; 16]);
        let mac = hmac_sha256(&CHALLENGE_KEY, &body);
        let mut output = vec![0_u8; 0x30];
        output[4..36].copy_from_slice(&mac);
        output.extend_from_slice(&body);
        output
    }

    fn authentication_request(ssid: &[u8; 16], random: &[u8; 16], token: u64) -> Vec<u8> {
        let mut payload = vec![0_u8; 0x64];
        payload[..6].copy_from_slice(b"Player");
        payload[32..34].copy_from_slice(&2_u16.to_be_bytes());
        payload[34] = HOST_PLATFORM;
        payload.extend_from_slice(&challenge_request(token));
        let size = payload.len() as u16;

        let mut output = Vec::new();
        output.extend_from_slice(&NINTENDO_OUI);
        output.extend_from_slice(&AUTHENTICATION_FRAME_TYPE);
        output.push(0);
        output.extend_from_slice(&[4, size as u8, 0, 0, (size >> 8) as u8, 0, 0, 0]);
        output.extend_from_slice(&network_id(ssid));
        output.extend_from_slice(random);
        output.extend_from_slice(&[0x55; 16]);
        output.extend_from_slice(&payload);
        output
    }

    #[test]
    fn parses_switch_v4_challenge_request() -> Result<(), Box<dyn Error>> {
        let ssid = [0x33; 16];
        let random = [0x44; 16];
        let encoded = authentication_request(&ssid, &random, 0x0102_0304_0506_0708);
        assert_eq!(encoded.len(), 946);
        let request = parse_request(&encoded, &ssid, &random, 0x0102_0304_0506_0708)?;
        assert_eq!(request.version, 4);
        assert_eq!(request.username, b"Player");
        assert_eq!(request.app_version, 2);
        assert_eq!(request.platform, HOST_PLATFORM);
        Ok(())
    }

    #[test]
    fn rejects_tampered_challenge() {
        let ssid = [0x33; 16];
        let random = [0x44; 16];
        let mut encoded = authentication_request(&ssid, &random, 7);
        if let Some(last) = encoded.last_mut() {
            *last ^= 1;
        }
        assert!(parse_request(&encoded, &ssid, &random, 7).is_err());
    }

    #[test]
    fn encodes_challenge_success_response() -> Result<(), Box<dyn Error>> {
        let ssid = [0x33; 16];
        let random = [0x44; 16];
        let encoded = authentication_request(&ssid, &random, 9);
        let request = parse_request(&encoded, &ssid, &random, 9)?;
        let response = encode_success_response(&request, &ssid, &random, 0x1234)?;
        assert_eq!(response.len(), 466);
        assert_eq!(&response[..6], &[0x00, 0x22, 0xaa, 0x01, 0x02, 0]);
        assert_eq!(&response[6..14], &[4, 0x84, 0, 1, 1, 0, 0, 0]);
        assert_eq!(&response[62..78], &[0x55; 16]);
        assert_eq!(response[78], HOST_PLATFORM);
        assert_eq!(response.len() - 0x100, 210);
        assert_eq!(
            hex::encode(Sha256::digest(&response[210..])),
            "af83d1750e5dafc064881f582d822d4c761f89c07cf520ed71da7bcdb5f83679"
        );
        Ok(())
    }
}
