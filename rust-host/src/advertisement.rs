use aes::Aes128;
use ctr::cipher::{KeyIvInit, StreamCipher};
use sha2::{Digest, Sha256};
use std::error::Error;

use crate::crypto::ProdKeys;
use crate::profile::{
    APPLICATION_DATA, APPLICATION_VERSION, DEFAULT_CHANNEL, HOST_PLATFORM, LOCAL_COMMUNICATION_ID,
    MAX_PARTICIPANTS, SCENE_ID,
};

type Aes128Ctr = ctr::Ctr128BE<Aes128>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GuestAdvertisement {
    pub mac_address: [u8; 6],
    pub name: Vec<u8>,
    pub app_version: u16,
    pub platform: u8,
}

impl GuestAdvertisement {
    pub fn encode_state(&self) -> Result<Vec<u8>, Box<dyn Error>> {
        if self.name.len() > 32 {
            return Err("participant name is longer than 32 bytes".into());
        }
        let mut output = Vec::with_capacity(14 + self.name.len());
        output.extend_from_slice(b"GST1");
        output.extend_from_slice(&self.mac_address);
        output.extend_from_slice(&self.app_version.to_be_bytes());
        output.push(self.platform);
        output.push(u8::try_from(self.name.len())?);
        output.extend_from_slice(&self.name);
        Ok(output)
    }

    pub fn decode_state(data: &[u8]) -> Result<Self, Box<dyn Error>> {
        if data.len() < 14 || &data[..4] != b"GST1" {
            return Err("participant state header is invalid".into());
        }
        let name_length = usize::from(data[13]);
        if name_length > 32 || data.len() != 14 + name_length {
            return Err("participant state name has wrong size".into());
        }
        Ok(Self {
            mac_address: data[4..10].try_into()?,
            app_version: u16::from_be_bytes(data[10..12].try_into()?),
            platform: data[12],
            name: data[14..].to_vec(),
        })
    }
}

pub struct HostAdvertisement<'a> {
    pub source_mac: [u8; 6],
    pub name: &'a [u8],
    pub ssid: [u8; 16],
    pub server_random: [u8; 16],
    pub nonce: [u8; 4],
    pub challenge: u64,
    pub network_number: u8,
    pub guest: Option<&'a GuestAdvertisement>,
    pub application_data: &'a [u8],
}

impl HostAdvertisement<'_> {
    pub fn encode(&self, keys: &ProdKeys) -> Result<Vec<u8>, Box<dyn Error>> {
        if self.name.len() > 32 {
            return Err("participant name is longer than 32 bytes".into());
        }
        if !(1..=127).contains(&self.network_number) {
            return Err("network number must be between 1 and 127".into());
        }
        if self.application_data.len() > 384 {
            return Err("application data is longer than 384 bytes".into());
        }

        let mut network_id = Vec::with_capacity(32);
        network_id.extend_from_slice(&LOCAL_COMMUNICATION_ID.to_be_bytes());
        network_id.extend_from_slice(&[0; 2]);
        network_id.extend_from_slice(&SCENE_ID.to_be_bytes());
        network_id.extend_from_slice(&[0; 4]);
        network_id.extend_from_slice(&self.ssid);

        let mut plaintext = vec![0_u8; 0x500];
        plaintext[0..16].copy_from_slice(&self.server_random);
        plaintext[0x10..0x12].copy_from_slice(&1_u16.to_be_bytes());
        let band_channel = (2_u16 << 10) | u16::from(DEFAULT_CHANNEL);
        plaintext[0x14..0x16].copy_from_slice(&band_channel.to_be_bytes());
        plaintext[0x16] = MAX_PARTICIPANTS;
        plaintext[0x17] = if self.guest.is_some() { 2 } else { 1 };

        let node = 0x18;
        plaintext[node..node + 4].copy_from_slice(&[169, 254, self.network_number, 1]);
        plaintext[node + 4..node + 10].copy_from_slice(&self.source_mac);
        plaintext[node + 0x0a] = 1;
        plaintext[node + 0x0b] = HOST_PLATFORM;
        plaintext[node + 0x0c..node + 0x0c + self.name.len()].copy_from_slice(self.name);
        plaintext[node + 0x2c..node + 0x2e].copy_from_slice(&APPLICATION_VERSION.to_be_bytes());
        if let Some(guest) = self.guest {
            if guest.name.len() > 32 {
                return Err("guest name is longer than 32 bytes".into());
            }
            let node = 0x50;
            plaintext[node..node + 4].copy_from_slice(&[169, 254, self.network_number, 2]);
            plaintext[node + 4..node + 10].copy_from_slice(&guest.mac_address);
            plaintext[node + 0x0a] = 1;
            plaintext[node + 0x0b] = guest.platform;
            plaintext[node + 0x0c..node + 0x0c + guest.name.len()].copy_from_slice(&guest.name);
            plaintext[node + 0x2c..node + 0x2e].copy_from_slice(&guest.app_version.to_be_bytes());
        }
        plaintext[0x1da..0x1dc]
            .copy_from_slice(&(self.application_data.len() as u16).to_be_bytes());
        plaintext[0x1dc..0x1dc + self.application_data.len()]
            .copy_from_slice(self.application_data);
        plaintext[0x4f8..0x500].copy_from_slice(&self.challenge.to_be_bytes());

        let mut header = network_id.clone();
        header.extend_from_slice(&[4, 2]);
        header.extend_from_slice(&(plaintext.len() as u16).to_be_bytes());
        header.extend_from_slice(&self.nonce);

        let mut integrity_input = header.clone();
        integrity_input.extend_from_slice(&[0; 32]);
        integrity_input.extend_from_slice(&plaintext);
        let integrity = Sha256::digest(&integrity_input);

        let key = keys.derive_advertise_key(&network_id)?;
        let mut counter = [0_u8; 16];
        counter[..4].copy_from_slice(&self.nonce);
        let mut encrypted = Vec::with_capacity(32 + plaintext.len());
        encrypted.extend_from_slice(&integrity);
        encrypted.extend_from_slice(&plaintext);
        let mut cipher = Aes128Ctr::new_from_slices(&key, &counter)
            .map_err(|_| "invalid AES-CTR key or counter")?;
        cipher.apply_keystream(&mut encrypted);

        let mut packet = Vec::with_capacity(24 + 12 + header.len() + encrypted.len());
        packet.extend_from_slice(&[0xd0, 0, 0, 0]);
        packet.extend_from_slice(&[0xff; 6]);
        packet.extend_from_slice(&self.source_mac);
        packet.extend_from_slice(&[0xff; 6]);
        packet.extend_from_slice(&[0; 2]);
        packet.extend_from_slice(&[0x7f, 0x00, 0x22, 0xaa, 0x04, 0x00, 0x01, 0x01]);
        packet.extend_from_slice(&[0; 4]);
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&encrypted);
        Ok(packet)
    }
}

fn selftest_keys() -> Result<ProdKeys, Box<dyn Error>> {
    ProdKeys::parse(
        "master_key_00=00000000000000000000000000000000\n\
         aes_kek_generation_source=11111111111111111111111111111111\n\
         aes_key_generation_source=22222222222222222222222222222222\n",
    )
}

pub fn selftest_packet_hex() -> Result<String, Box<dyn Error>> {
    let packet = HostAdvertisement {
        source_mac: [0x94, 0x83, 0xc4, 0x87, 0x66, 0x02],
        name: b"Codex",
        ssid: [0x33; 16],
        server_random: [0x44; 16],
        nonce: [0x55, 0x66, 0x77, 0x88],
        challenge: 0x0102_0304_0506_0708,
        network_number: 42,
        guest: None,
        application_data: APPLICATION_DATA,
    }
    .encode(&selftest_keys()?)?;
    Ok(hex::encode(packet))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_vector_is_stable() -> Result<(), Box<dyn Error>> {
        let encoded = selftest_packet_hex()?;
        let bytes = hex::decode(encoded)?;
        assert_eq!(bytes.len(), 1388);
        assert_eq!(
            hex::encode(Sha256::digest(&bytes)),
            "7aca0643edffc3dfd52e792b916082cd3099e31ed1f67615fa02b41fe626aa20"
        );
        Ok(())
    }

    #[test]
    fn guest_state_round_trip() -> Result<(), Box<dyn Error>> {
        let guest = GuestAdvertisement {
            mac_address: [1, 2, 3, 4, 5, 6],
            name: b"Player".to_vec(),
            app_version: 2,
            platform: 1,
        };
        assert_eq!(
            GuestAdvertisement::decode_state(&guest.encode_state()?)?,
            guest
        );
        Ok(())
    }
}
