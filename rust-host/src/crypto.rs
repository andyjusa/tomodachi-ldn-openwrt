use aes::Aes128;
use aes::cipher::{BlockDecrypt, KeyInit};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::error::Error;
use std::fs;
use std::path::Path;

const ADVERTISE_KEY_SOURCE: [u8; 16] = [
    0x19, 0x18, 0x84, 0x74, 0x3e, 0x24, 0xc7, 0x7d, 0x87, 0xc6, 0x9e, 0x42, 0x07, 0xd0, 0xc4, 0x38,
];
const DATA_KEY_SOURCE: [u8; 16] = [
    0xf1, 0xe7, 0x01, 0x84, 0x19, 0xa8, 0x4f, 0x71, 0x1d, 0xa7, 0x14, 0xc2, 0xcf, 0x91, 0x9c, 0x9c,
];

pub struct ProdKeys {
    values: HashMap<String, Vec<u8>>,
}

impl ProdKeys {
    pub fn parse(text: &str) -> Result<Self, Box<dyn Error>> {
        let mut values = HashMap::new();
        for (index, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((name, encoded)) = line.split_once('=') else {
                return Err(format!("invalid prod.keys line {}", index + 1).into());
            };
            let value = hex::decode(encoded.trim())?;
            values.insert(name.trim().to_owned(), value);
        }
        Ok(Self { values })
    }

    pub fn load(path: &Path) -> Result<Self, Box<dyn Error>> {
        Self::parse(&fs::read_to_string(path)?)
    }

    fn key16(&self, name: &str) -> Result<[u8; 16], Box<dyn Error>> {
        let value = self
            .values
            .get(name)
            .ok_or_else(|| format!("prod.keys is missing: {name}"))?;
        value
            .as_slice()
            .try_into()
            .map_err(|_| format!("prod.keys entry {name} is not 16 bytes").into())
    }

    fn derive_key(&self, material: &[u8], source: [u8; 16]) -> Result<[u8; 16], Box<dyn Error>> {
        let master = self.key16("master_key_00")?;
        let kek_source = self.key16("aes_kek_generation_source")?;
        let key_source = self.key16("aes_key_generation_source")?;
        let key = decrypt_block(master, kek_source)?;
        let key = decrypt_block(key, source)?;
        let key = decrypt_block(key, key_source)?;
        let digest = Sha256::digest(material);
        let material: [u8; 16] = digest[..16]
            .try_into()
            .map_err(|_| "SHA-256 prefix has an unexpected size")?;
        decrypt_block(key, material)
    }

    pub fn derive_advertise_key(&self, network_id: &[u8]) -> Result<[u8; 16], Box<dyn Error>> {
        self.derive_key(network_id, ADVERTISE_KEY_SOURCE)
    }

    pub fn derive_data_key(
        &self,
        server_random: &[u8; 16],
        password: &[u8],
    ) -> Result<[u8; 16], Box<dyn Error>> {
        if !(16..=64).contains(&password.len()) {
            return Err("LDN password must contain between 16 and 64 bytes".into());
        }
        let mut material = Vec::with_capacity(server_random.len() + password.len());
        material.extend_from_slice(server_random);
        material.extend_from_slice(password);
        self.derive_key(&material, DATA_KEY_SOURCE)
    }
}

fn decrypt_block(key: [u8; 16], block: [u8; 16]) -> Result<[u8; 16], Box<dyn Error>> {
    let cipher = Aes128::new_from_slice(&key).map_err(|_| "invalid AES-128 key")?;
    let mut output = block.into();
    cipher.decrypt_block(&mut output);
    Ok(output.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_missing_key() -> Result<(), Box<dyn Error>> {
        let keys = ProdKeys::parse("master_key_00 = 00000000000000000000000000000000")?;
        let error = keys.derive_advertise_key(&[0; 32]).err();
        assert!(error.is_some());
        Ok(())
    }

    #[test]
    fn data_key_is_stable() -> Result<(), Box<dyn Error>> {
        let keys = ProdKeys::parse(
            "master_key_00=00000000000000000000000000000000\n\
             aes_kek_generation_source=11111111111111111111111111111111\n\
             aes_key_generation_source=22222222222222222222222222222222\n",
        )?;
        assert_eq!(
            hex::encode(keys.derive_data_key(&[0x44; 16], b"ABCDEFGHIJKLMNOPQRSTUVWXYZ")?),
            "ca51fc177fdf2e7d0a1fcf867e081351"
        );
        Ok(())
    }
}
