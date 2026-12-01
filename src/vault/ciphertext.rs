//! The only place a [`Ciphertext`] can be made.
//!
//! [`crate::walrus::store`] accepts nothing but a `Ciphertext`, so this file is what guarantees
//! that cleartext is never uploaded. Keep it small. The tuple field is private to this module,
//! and [`encrypt`] is the only code here that fills it, after the age encryptor has run. Do not
//! add another constructor, a `From<Vec<u8>>`, a `Default`, a `Clone`, or any `&mut` access.

use std::io::Write;

use age::{Encryptor, Recipient, x25519};
use anyhow::{Context, Result};

/// Bytes that came out of age encryption.
pub struct Ciphertext(Vec<u8>);

impl Ciphertext {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::ops::Deref for Ciphertext {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

/// Encrypts `plaintext` to every recipient in `recipients`. Fails if there are none.
pub(super) fn encrypt(plaintext: &[u8], recipients: &[x25519::Recipient]) -> Result<Ciphertext> {
    let encryptor = Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn Recipient))
        .context("cannot set up encryption")?;
    let mut out = Vec::new();
    let mut writer = encryptor.wrap_output(&mut out)?;
    writer.write_all(plaintext)?;
    writer.finish()?;
    Ok(Ciphertext(out))
}
