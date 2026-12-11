use crate::Result;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub(crate) type Id = [u8; 16];
pub(crate) type Key = [u8; 32];

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut result = [0; N];
    getrandom::getrandom(&mut result)?;
    Ok(result)
}

pub(crate) fn hash(bytes: &[u8]) -> Key {
    Sha256::digest(bytes).into()
}

pub(crate) fn derive(secret: &[u8], label: &str, context: &impl Serialize) -> Result<Key> {
    let mut result = [0; 32];
    let info = serde_json::to_vec(&("pairlink/v1", label, context))?;
    Hkdf::<Sha256>::new(None, secret)
        .expand(&info, &mut result)
        .map_err(|_| "key derivation failed")?;
    Ok(result)
}

pub(crate) fn mac(key: &Key, bytes: &[u8]) -> Key {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("valid HMAC key");
    mac.update(bytes);
    mac.finalize().into_bytes().into()
}

pub(crate) fn verify(key: &Key, bytes: &[u8], tag: &Key) -> Result<()> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("valid HMAC key");
    mac.update(bytes);
    mac.verify_slice(tag)
        .map_err(|_| "pairing confirmation failed".into())
}

pub(crate) fn seal(key: &Key, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<24>()?;
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "encryption failed")?;
    Ok([nonce.as_slice(), &ciphertext].concat())
}

pub(crate) fn open(key: &Key, aad: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ciphertext.len() < 40 {
        return Err("truncated ciphertext".into());
    }
    let (nonce, ciphertext) = ciphertext.split_at(24);
    Ok(Zeroizing::new(
        XChaCha20Poly1305::new(key.into())
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| "authentication failed")?,
    ))
}

pub(crate) fn code(kind: &str, value: &impl Serialize) -> Result<String> {
    let payload = Zeroizing::new(serde_json::to_vec(value)?);
    Ok(format!(
        "pairlink-v1.{kind}.{}",
        URL_SAFE_NO_PAD.encode(&*payload)
    ))
}

pub(crate) fn decode<T: DeserializeOwned>(kind: &str, code: &str) -> Result<T> {
    let body = code.trim();
    if body.len() > 4096 {
        return Err("pairing code is too long".into());
    }
    let data = body
        .strip_prefix(&format!("pairlink-v1.{kind}."))
        .ok_or("wrong type of pairing code")?;
    let bytes = Zeroizing::new(URL_SAFE_NO_PAD.decode(data)?);
    Ok(serde_json::from_slice(&bytes)?)
}
