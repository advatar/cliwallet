//! Core types and crypto helpers for Email VC Issuer.
//!
//! This crate deliberately implements a small, auditable subset of what we need
//! for the first pilot: Ed25519 JWKs, compact JWS, holder challenge proofs and a
//! VC-JWT shaped EmailAddressCredential.

pub mod credential;
pub mod crypto;
pub mod discovery;
pub mod proof;
pub mod types;

pub use credential::*;
pub use crypto::*;
pub use discovery::*;
pub use proof::*;
pub use types::*;
