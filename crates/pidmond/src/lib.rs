#![forbid(unsafe_code)]

pub mod config;

#[cfg(unix)]
pub mod ipc;
