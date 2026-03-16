/// Scope bitmask constants
pub const SCOPE_READ: u16 = 0x0001;
pub const SCOPE_WRITE: u16 = 0x0002;
pub const SCOPE_DELETE: u16 = 0x0004;
pub const SCOPE_ADMIN: u16 = 0x0008;
pub const SCOPE_WEBHOOK: u16 = 0x0010;
pub const SCOPE_ALL: u16 = 0x001F;

/// PDA seed prefixes
pub const REGISTRY_SEED: &[u8] = b"registry";
pub const API_KEY_SEED: &[u8] = b"api_key";
pub const USAGE_SEED: &[u8] = b"usage";

/// Maximum name length in bytes
pub const MAX_NAME_LEN: usize = 32;
