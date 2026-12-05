//! Client for the sandboxed WIP-201 Engine.
//!
//! Launch, jail, seccomp policy, the one-shot worker pool and framed IPC come from
//! `tabernaculum`; the envelope comes from `flamingo-engine-interface`. This crate forwards a
//! payload unchanged and checks the Engine's response.
mod client;

pub use client::{
    EngineClient, EngineFailure, Exchange, Outcome, Verdict, accepts_ready, connection,
};
pub use flamingo_engine_interface::ErrorCode;
