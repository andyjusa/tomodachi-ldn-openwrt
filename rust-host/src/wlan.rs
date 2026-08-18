use std::collections::BTreeMap;
use std::error::Error;

const BROADCAST: [u8; 6] = [0xff; 6];
const SUPPORTED_RATES: [u8; 8] = [0x82, 0x84, 0x8b, 0x96, 0x24, 0x30, 0x48, 0x6c];
const EXTENDED_RATES: [u8; 4] = [0x0c, 0x12, 0x18, 0x60];

pub const EID_SSID: u8 = 0;
pub const EID_SUPPORTED_RATES: u8 = 1;
pub const EID_SUPPORTED_CHANNELS: u8 = 36;
pub const EID_HT_CAPABILITY: u8 = 45;
pub const EID_EXT_CAPABILITY: u8 = 127;

#[derive(Debug, PartialEq, Eq)]
pub enum ManagementFrame {
    ProbeRequest {
        source: [u8; 6],
        ssid: Option<Vec<u8>>,
    },
    Authentication {
        source: [u8; 6],
        bssid: [u8; 6],
        algorithm: u16,
        sequence: u16,
    },
    AssociationRequest {
        source: [u8; 6],
        capability: u16,
        listen_interval: u16,
        elements: BTreeMap<u8, Vec<u8>>,
    },
    Disconnected {
        source: [u8; 6],
    },
    Other,
}

fn read_mac(data: &[u8], offset: usize) -> Result<[u8; 6], Box<dyn Error>> {
    data.get(offset..offset + 6)
        .ok_or("truncated 802.11 MAC address")?
        .try_into()
        .map_err(|_| Box::<dyn Error>::from("invalid 802.11 MAC address"))
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, Box<dyn Error>> {
    let bytes: [u8; 2] = data
        .get(offset..offset + 2)
        .ok_or("truncated 802.11 field")?
        .try_into()
        .map_err(|_| Box::<dyn Error>::from("invalid 802.11 field"))?;
    Ok(u16::from_le_bytes(bytes))
}

fn parse_elements(data: &[u8]) -> Result<BTreeMap<u8, Vec<u8>>, Box<dyn Error>> {
    let mut elements = BTreeMap::new();
    let mut offset = 0;
    while offset < data.len() {
        let id = *data.get(offset).ok_or("truncated information element")?;
        let length = usize::from(
            *data
                .get(offset + 1)
                .ok_or("truncated information element")?,
        );
        let value = data
            .get(offset + 2..offset + 2 + length)
            .ok_or("truncated information element value")?;
        elements.insert(id, value.to_vec());
        offset += 2 + length;
    }
    Ok(elements)
}

pub fn parse_management_frame(data: &[u8]) -> Result<ManagementFrame, Box<dyn Error>> {
    if data.len() < 24 {
        return Err("truncated 802.11 management frame".into());
    }
    let frame_control = read_u16(data, 0)?;
    if frame_control & 0x000f != 0 {
        return Ok(ManagementFrame::Other);
    }
    let subtype = ((frame_control >> 4) & 0x0f) as u8;
    let source = read_mac(data, 10)?;
    match subtype {
        4 => {
            let elements = parse_elements(&data[24..])?;
            Ok(ManagementFrame::ProbeRequest {
                source,
                ssid: elements.get(&EID_SSID).cloned(),
            })
        }
        11 => {
            if data.len() < 30 {
                return Err("truncated authentication frame".into());
            }
            Ok(ManagementFrame::Authentication {
                source,
                bssid: read_mac(data, 16)?,
                algorithm: read_u16(data, 24)?,
                sequence: read_u16(data, 26)?,
            })
        }
        0 => {
            if data.len() < 28 {
                return Err("truncated association request".into());
            }
            Ok(ManagementFrame::AssociationRequest {
                source,
                capability: read_u16(data, 24)?,
                listen_interval: read_u16(data, 26)?,
                elements: parse_elements(&data[28..])?,
            })
        }
        10 | 12 => Ok(ManagementFrame::Disconnected { source }),
        _ => Ok(ManagementFrame::Other),
    }
}

fn mac_header(subtype: u8, target: [u8; 6], source: [u8; 6], bssid: [u8; 6]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(24);
    frame.extend_from_slice(&(u16::from(subtype) << 4).to_le_bytes());
    frame.extend_from_slice(&0_u16.to_le_bytes());
    frame.extend_from_slice(&target);
    frame.extend_from_slice(&source);
    frame.extend_from_slice(&bssid);
    frame.extend_from_slice(&0_u16.to_le_bytes());
    frame
}

fn push_ie(output: &mut Vec<u8>, id: u8, value: &[u8]) -> Result<(), Box<dyn Error>> {
    let length = u8::try_from(value.len()).map_err(|_| "information element is too long")?;
    output.extend_from_slice(&[id, length]);
    output.extend_from_slice(value);
    Ok(())
}

fn rsn() -> [u8; 20] {
    [
        1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 4, 1, 0, 0x00, 0x0f, 0xac, 2, 0x0c, 0,
    ]
}

pub fn beacon_head(source: [u8; 6]) -> Vec<u8> {
    let mut frame = mac_header(8, BROADCAST, source, source);
    frame.extend_from_slice(&0_u64.to_le_bytes());
    frame.extend_from_slice(&100_u16.to_le_bytes());
    frame.extend_from_slice(&0x0511_u16.to_le_bytes());
    frame
}

pub fn beacon_tail(channel: u8) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut output = Vec::new();
    push_ie(&mut output, EID_SSID, &[0; 32])?;
    push_ie(&mut output, EID_SUPPORTED_RATES, &SUPPORTED_RATES)?;
    push_ie(&mut output, 3, &[channel])?;
    push_ie(&mut output, 5, &[1, 2, 0, 0])?;
    push_ie(&mut output, 7, &[0x55, 0x53, 0x20, 0x01, 0x0d, 0x1e])?;
    push_ie(&mut output, 32, &[0])?;
    push_ie(&mut output, 35, &[0x11, 0])?;
    push_ie(&mut output, 42, &[0])?;
    push_ie(&mut output, 50, &EXTENDED_RATES)?;
    push_ie(&mut output, 48, &rsn())?;
    push_ie(
        &mut output,
        45,
        &[
            0, 0, 0x17, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    )?;
    let mut ht_operation = vec![channel, 0x08, 0, 0, 0, 0];
    ht_operation.extend_from_slice(&[0; 16]);
    push_ie(&mut output, 61, &ht_operation)?;
    push_ie(&mut output, 127, &[0x04, 0, 0, 0, 0, 0, 0, 0x40])?;
    push_ie(&mut output, 221, &[0x00, 0x22, 0xaa, 0x10, 0x01, 0x01])?;
    push_ie(
        &mut output,
        221,
        &[0x00, 0x10, 0x18, 0x02, 0x00, 0x00, 0x1c, 0x00, 0x00],
    )?;
    push_ie(
        &mut output,
        221,
        &hex::decode("0050f2020101810003a6000027a4000042435e0062322f00")?,
    )?;
    Ok(output)
}

pub fn probe_response(
    source: [u8; 6],
    target: [u8; 6],
    ssid: &[u8],
    channel: u8,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = mac_header(5, target, source, source);
    frame.extend_from_slice(&0_u64.to_le_bytes());
    frame.extend_from_slice(&100_u16.to_le_bytes());
    frame.extend_from_slice(&0x0511_u16.to_le_bytes());
    push_ie(&mut frame, EID_SSID, ssid)?;
    push_ie(&mut frame, EID_SUPPORTED_RATES, &SUPPORTED_RATES)?;
    push_ie(&mut frame, 3, &[channel])?;
    push_ie(&mut frame, 48, &rsn())?;
    Ok(frame)
}

pub fn authentication_response(source: [u8; 6], target: [u8; 6]) -> Vec<u8> {
    let mut frame = mac_header(11, target, source, source);
    frame.extend_from_slice(&0_u16.to_le_bytes());
    frame.extend_from_slice(&2_u16.to_le_bytes());
    frame.extend_from_slice(&0_u16.to_le_bytes());
    frame
}

pub fn association_response(
    source: [u8; 6],
    target: [u8; 6],
    aid: u16,
    channel: u8,
) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = mac_header(1, target, source, source);
    frame.extend_from_slice(&0x0411_u16.to_le_bytes());
    frame.extend_from_slice(&0_u16.to_le_bytes());
    frame.extend_from_slice(&(aid | 0xc000).to_le_bytes());
    push_ie(&mut frame, EID_SUPPORTED_RATES, &SUPPORTED_RATES)?;
    push_ie(
        &mut frame,
        EID_HT_CAPABILITY,
        &[
            0, 0, 0x17, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    )?;
    push_ie(&mut frame, 50, &EXTENDED_RATES)?;
    let mut ht_operation = vec![channel, 0x08, 0x04, 0, 0, 0];
    ht_operation.extend_from_slice(&[0; 16]);
    push_ie(&mut frame, 61, &ht_operation)?;
    push_ie(&mut frame, EID_EXT_CAPABILITY, &[0x04, 0, 0, 0, 0, 0, 0, 0])?;
    push_ie(
        &mut frame,
        221,
        &[0x00, 0x10, 0x18, 0x02, 0x00, 0x00, 0x1c, 0x00, 0x00],
    )?;
    push_ie(
        &mut frame,
        221,
        &hex::decode("0050f2020101000003a4000027a4000042435e0062322f00")?,
    )?;
    Ok(frame)
}

pub fn epigram_frame(source: [u8; 6], target: [u8; 6]) -> Result<Vec<u8>, Box<dyn Error>> {
    let mut frame = mac_header(13, target, source, source);
    frame.extend_from_slice(&hex::decode(
        "7f00904cdd1afeedfacedeadbeef010000000a00000000000000000000000000",
    )?);
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_response_matches_public_shape() -> Result<(), Box<dyn Error>> {
        let frame = probe_response([1, 2, 3, 4, 5, 6], [6, 5, 4, 3, 2, 1], &[b'3'; 32], 6)?;
        assert_eq!(frame.len(), 24 + 12 + 34 + 10 + 3 + 22);
        assert_eq!(&frame[34..36], &0x0511_u16.to_le_bytes());
        Ok(())
    }

    #[test]
    fn parser_rejects_truncated_elements() {
        let mut frame = mac_header(4, BROADCAST, [1; 6], BROADCAST);
        frame.extend_from_slice(&[EID_SSID, 4, 1]);
        assert!(parse_management_frame(&frame).is_err());
    }
}
