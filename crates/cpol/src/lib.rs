pub mod api;
pub mod engine;
pub mod notify;
pub mod store;
pub mod sync;
pub mod verify;

pub const MODULE: &str = "cpol";

#[cfg(test)]
mod tests;
