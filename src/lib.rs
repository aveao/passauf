//! passauf, as a library.
//!
//! The pieces are layered roughly the way a read runs:
//!
//! - [`smartcard_abstractions`] gets bytes to and from a card. Bring your own
//!   transport with [`smartcard_abstractions::CallbackSmartcard`], or use the
//!   PC/SC and Proxmark backends when their features are on.
//! - [`iso7816`] builds and exchanges APDUs, [`secure_messaging`] wraps them
//!   once a session exists.
//! - [`icao9303`] and [`pace`] establish that session, with BAC and PACE.
//! - [`chip_authentication`] and [`active_authentication`] check that the chip is not a
//!   copy, once it has been read.
//! - [`terminal_authentication`] shows a chip the certificates that restricted files need.
//! - [`dg_parsers`] turns the files that come back into the types in [`types`].
//! - [`session`] drives all of the above and hands back a [`session::DocumentRead`].
//!
//! [`session::read_document`] is the whole thing in one call, and is what both
//! the CLI and the Android app use.

#[cfg(feature = "pace")]
pub mod active_authentication;
#[cfg(feature = "pace")]
pub mod chip_authentication;
pub mod dg_parsers;
pub mod helpers;
pub mod icao9303;
pub mod images;
#[cfg(feature = "pace")]
pub mod inventory;
pub mod iso7816;
pub mod lds2;
#[cfg(feature = "pace")]
pub mod pace;
#[cfg(feature = "proxmark")]
pub mod proxmark;
pub mod secure_messaging;
pub mod session;
pub mod smartcard_abstractions;
#[cfg(feature = "pace")]
pub mod terminal_authentication;
pub mod types;
pub mod wsq;

#[cfg(all(test, feature = "pace"))]
mod test_document;

/// The JNI surface the Android app calls. Nothing else should need it.
#[cfg(feature = "android")]
mod ffi;
