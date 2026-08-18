use std::error::Error;

pub const CHUNK_SIZE: usize = 536;
pub const MAX_PAYLOAD: usize = 64 * 1024 * 1024;

#[derive(Debug, Eq, PartialEq)]
pub enum Message {
    Supply(Vec<u8>),
    Accept,
    Reject,
}

pub fn encode_supply(payload: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    if payload.len() > MAX_PAYLOAD {
        return Err(format!("CLTP payload exceeds the {MAX_PAYLOAD}-byte limit").into());
    }
    let mut encoded = format!("CLTP SUPPLY 0x{:x}\0", payload.len() + 1).into_bytes();
    encoded.extend_from_slice(payload);
    encoded.push(0);
    Ok(encoded)
}

pub struct Decoder {
    buffer: Vec<u8>,
    expected_payload: Option<usize>,
}

impl Decoder {
    pub fn new() -> Self {
        Self {
            buffer: Vec::new(),
            expected_payload: None,
        }
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Message>, Box<dyn Error>> {
        self.buffer.extend_from_slice(data);
        let mut messages = Vec::new();
        loop {
            if let Some(payload_size) = self.expected_payload {
                let needed = payload_size.checked_add(1).ok_or("CLTP size overflow")?;
                if self.buffer.len() < needed {
                    break;
                }
                if self.buffer[payload_size] != 0 {
                    return Err("CLTP payload is not null terminated".into());
                }
                let payload = self.buffer.drain(..payload_size).collect();
                self.buffer.drain(..1);
                self.expected_payload = None;
                messages.push(Message::Supply(payload));
                continue;
            }

            let Some(terminator) = self.buffer.iter().position(|value| *value == 0) else {
                break;
            };
            let control_bytes: Vec<u8> = self.buffer.drain(..terminator).collect();
            self.buffer.drain(..1);
            let control = std::str::from_utf8(&control_bytes)?;
            match control {
                "CLTP ACCEPT" => messages.push(Message::Accept),
                "CLTP REJECT" => messages.push(Message::Reject),
                _ => {
                    let encoded_size = control
                        .strip_prefix("CLTP SUPPLY 0x")
                        .ok_or_else(|| format!("unknown CLTP control message: {control:?}"))?;
                    let total_size = usize::from_str_radix(encoded_size, 16)
                        .map_err(|_| "CLTP SUPPLY contains an invalid hexadecimal size")?;
                    if total_size < 1 {
                        return Err("CLTP SUPPLY size must include its terminator".into());
                    }
                    let payload_size = total_size - 1;
                    if payload_size > MAX_PAYLOAD {
                        return Err(
                            format!("CLTP payload exceeds the {MAX_PAYLOAD}-byte limit").into()
                        );
                    }
                    self.expected_payload = Some(payload_size);
                }
            }
        }
        Ok(messages)
    }

    pub fn finish(&self) -> Result<(), Box<dyn Error>> {
        if self.expected_payload.is_some() || !self.buffer.is_empty() {
            return Err("truncated CLTP stream".into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn incremental_round_trip_matches_python_contract() -> Result<(), Box<dyn Error>> {
        let payload: Vec<u8> = (0..1200).map(|index| (index % 251) as u8).collect();
        let encoded = encode_supply(&payload)?;
        for split in [1, 5, 17, CHUNK_SIZE] {
            let mut decoder = Decoder::new();
            let mut messages = Vec::new();
            for chunk in encoded.chunks(split) {
                messages.extend(decoder.feed(chunk)?);
            }
            decoder.finish()?;
            assert_eq!(messages, vec![Message::Supply(payload.clone())]);
        }
        Ok(())
    }
}
