//! Deterministic checks of the public did:webplus core API.

mod update_rules;
mod uri;

pub use update_rules::check_update_rules;
pub use uri::check_uri;
