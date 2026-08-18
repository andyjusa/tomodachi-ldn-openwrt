pub const LOCAL_COMMUNICATION_ID: u64 = 0x0100_51f0_207b_2000;
pub const SCENE_ID: u16 = 1;
pub const APPLICATION_VERSION: u16 = 2;
pub const DEFAULT_CHANNEL: u8 = 6;
pub const MAX_PARTICIPANTS: u8 = 2;
pub const HOST_PLATFORM: u8 = 1;
pub const APPLICATION_DATA: &[u8] = &[1];
pub const LDN_PASSWORD: &[u8; 26] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";

pub const PROFILE_JSON: &str = r#"{
  "local_communication_id": "010051f0207b2000",
  "scene_id": 1,
  "application_version": 2,
  "default_channel": 6,
  "maximum_participants": 2,
  "ldn_password_ascii": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  "transport": "CLTP over the LDN IPv4/TCP transport"
}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_the_python_profile() {
        assert_eq!(LOCAL_COMMUNICATION_ID, 0x0100_51f0_207b_2000);
        assert_eq!(SCENE_ID, 1);
        assert_eq!(APPLICATION_VERSION, 2);
        assert_eq!(DEFAULT_CHANNEL, 6);
        assert_eq!(MAX_PARTICIPANTS, 2);
        assert_eq!(HOST_PLATFORM, 1);
        assert_eq!(APPLICATION_DATA, [1]);
        assert_eq!(LDN_PASSWORD, b"ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    }
}
