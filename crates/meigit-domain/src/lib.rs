pub mod activity;
pub mod deps;
pub mod errors;
pub mod github;
pub mod invite;
pub mod journal;
pub mod models;
pub mod path;
pub mod rules;
pub mod secrets;
pub mod vault;

pub const APP_SCHEMA_VERSION: u32 = 1;
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
