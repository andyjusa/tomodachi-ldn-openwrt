use std::error::Error;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Participant {
    pub ip_address: [u8; 4],
    pub mac_address: [u8; 6],
    pub connected: bool,
    pub name: Vec<u8>,
    pub app_version: u16,
    pub platform: u8,
}

impl Participant {
    fn vacant() -> Self {
        Self {
            ip_address: [0; 4],
            mac_address: [0; 6],
            connected: false,
            name: Vec::new(),
            app_version: 0,
            platform: 1,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Registration {
    Joined(usize),
    Existing(usize),
}

pub struct ParticipantRegistry {
    network_number: u8,
    entries: Vec<Participant>,
}

impl ParticipantRegistry {
    pub fn new(
        network_number: u8,
        host_mac: [u8; 6],
        host_name: &[u8],
    ) -> Result<Self, Box<dyn Error>> {
        if !(1..=127).contains(&network_number) {
            return Err("network number must be between 1 and 127".into());
        }
        if host_name.len() > 32 {
            return Err("host name is longer than 32 bytes".into());
        }
        let mut entries = vec![Participant::vacant(); 8];
        entries[0] = Participant {
            ip_address: [169, 254, network_number, 1],
            mac_address: host_mac,
            connected: true,
            name: host_name.to_vec(),
            app_version: 2,
            platform: 1,
        };
        Ok(Self {
            network_number,
            entries,
        })
    }

    pub fn register(
        &mut self,
        mac_address: [u8; 6],
        name: &[u8],
        app_version: u16,
        platform: u8,
    ) -> Result<Registration, Box<dyn Error>> {
        if name.len() > 32 {
            return Err("participant name is longer than 32 bytes".into());
        }
        if let Some(index) = self
            .entries
            .iter()
            .position(|entry| entry.connected && entry.mac_address == mac_address)
        {
            return Ok(Registration::Existing(index));
        }
        let index = self
            .entries
            .iter()
            .position(|entry| !entry.connected)
            .ok_or("the network is full")?;
        self.entries[index] = Participant {
            ip_address: [169, 254, self.network_number, (index + 1) as u8],
            mac_address,
            connected: true,
            name: name.to_vec(),
            app_version,
            platform,
        };
        Ok(Registration::Joined(index))
    }

    pub fn connected_count(&self) -> usize {
        self.entries.iter().filter(|entry| entry.connected).count()
    }

    pub fn get(&self, index: usize) -> Option<&Participant> {
        self.entries.get(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retransmitted_registration_is_idempotent() -> Result<(), Box<dyn Error>> {
        let mut registry = ParticipantRegistry::new(28, [1, 2, 3, 4, 5, 6], b"host")?;
        let client = [6, 5, 4, 3, 2, 1];
        assert_eq!(
            registry.register(client, b"client", 2, 1)?,
            Registration::Joined(1)
        );
        assert_eq!(
            registry.register(client, b"client", 2, 1)?,
            Registration::Existing(1)
        );
        assert_eq!(registry.connected_count(), 2);
        let participant = registry.get(1).ok_or("participant was not registered")?;
        assert_eq!(participant.ip_address, [169, 254, 28, 2]);
        Ok(())
    }
}
