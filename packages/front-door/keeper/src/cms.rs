//! What KMS returns for a 32-byte secret: `CiphertextForRecipient`, a CMS
//! EnvelopedData (RFC 5652) in BER. PROTOCOL.md section 7.
//!
//! The content is AES-256-CBC without an integrity check, and it passes through the
//! host. So nothing here can report that a decryption went wrong: an answer of the
//! right shape always gives 32 bytes, right or wrong, and the caller compares.

use aes::cipher::{BlockDecrypt, KeyInit};
use aes::Aes256;
use openssl::encrypt::Decrypter;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Padding;
use zeroize::Zeroizing;

// The envelope through the IV has fixed framing.
// EnvelopedData version 2, one recipient, named by a 32-byte key identifier:
const START: &[u8] = b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x03\xa0\x80\
    \x30\x80\x02\x01\x02\x31\x82\x01\x6b\x30\x82\x01\x67\x02\x01\x02\x80\x20";
// RSAES-OAEP with SHA-256 and MGF1 with SHA-256, a 256-byte wrapped key:
const OAEP_SHA256: &[u8] = b"\x30\x3c\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x07\
    \x30\x2f\xa0\x0f\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\
    \xa1\x1c\x30\x1a\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x08\
    \x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x82\x01\x00";
// Data, AES-256-CBC, a 16-byte IV:
const AES_256_CBC: &[u8] = b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01\
    \x30\x1d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x01\x2a\x04\x10";

/// Four indefinite containers surround the content. A constructed `[0]` adds a
/// fifth, containing only nonempty OCTET STRINGs with short lengths.
fn ciphertext(rest: &[u8]) -> Option<[u8; 48]> {
    let field = rest.strip_suffix(&[0; 8])?;
    if let Some(bytes) = field.strip_prefix(&[0x80, 48]) {
        return bytes.try_into().ok();
    }
    let mut parts = field.strip_prefix(&[0xa0, 0x80])?.strip_suffix(&[0, 0])?;
    let mut content = [0; 48];
    let mut remaining = &mut content[..];
    while let [4, len @ 1..=48, rest @ ..] = parts {
        let (chunk, next) = rest.split_at_checked(usize::from(*len))?;
        let (dest, unused) = remaining.split_at_mut_checked(chunk.len())?;
        dest.copy_from_slice(chunk);
        remaining = unused;
        parts = next;
    }
    (parts.is_empty() && remaining.is_empty()).then_some(content)
}

pub(crate) struct Sealed<'a> {
    wrapped_key: &'a [u8; 256],
    iv: &'a [u8; 16],
    /// The 32-byte secret and one block of padding.
    content: [u8; 48],
}

impl Sealed<'_> {
    /// Checks the KMS envelope for a 32-byte secret and an RSA-2048 key. The
    /// host knows the shape already, so `None` tells it nothing.
    pub fn parse(cms: &[u8]) -> Option<Sealed<'_>> {
        let rest = cms.strip_prefix(START)?;
        let (_key_id, rest) = rest.split_first_chunk::<32>()?;
        let (wrapped_key, rest) = rest.strip_prefix(OAEP_SHA256)?.split_first_chunk()?;
        let (iv, rest) = rest.strip_prefix(AES_256_CBC)?.split_first_chunk()?;
        let content = ciphertext(rest)?;
        Some(Sealed { wrapped_key, iv, content })
    }

    pub fn dummy() -> Self {
        Self { wrapped_key: &[1; 256], iv: &[0; 16], content: [0; 48] }
    }

    /// Always gives a 32-byte candidate. The padding block is never decrypted.
    pub fn open(&self, key: &PKey<Private>) -> Zeroizing<[u8; 32]> {
        let cipher = Aes256::new(self.content_key(key)[..].into());
        let mut secret = Zeroizing::new([0; 32]);
        secret.copy_from_slice(&self.content[..32]);
        for block in secret.as_chunks_mut::<16>().0 {
            cipher.decrypt_block(block.into());
        }
        let previous = self.iv.iter().chain(&self.content[..16]);
        secret.iter_mut().zip(previous).for_each(|(byte, previous)| *byte ^= previous);
        secret
    }

    /// If the RSA decryption fails: a random key, and everything goes on as before.
    fn content_key(&self, key: &PKey<Private>) -> Zeroizing<[u8; 32]> {
        let unwrap = |into: &mut [u8]| -> Result<usize, ErrorStack> {
            let mut rsa = Decrypter::new(key)?;
            rsa.set_rsa_padding(Padding::PKCS1_OAEP)?;
            rsa.set_rsa_oaep_md(MessageDigest::sha256())?;
            rsa.set_rsa_mgf1_md(MessageDigest::sha256())?;
            rsa.decrypt(self.wrapped_key, into)
        };
        let random = Zeroizing::new(rand::random::<[u8; 32]>());
        let mut unwrapped = Zeroizing::new([0; 256]);
        let right = matches!(unwrap(&mut unwrapped[..]), Ok(32));
        let mask = 0u8.wrapping_sub(u8::from(right));
        let pick = |at: usize| (unwrapped[at] & mask) | (random[at] & !mask);
        Zeroizing::new(std::array::from_fn(pick))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::rsa::Rsa;

    #[test]
    fn failed_unwrap_still_returns_a_fresh_candidate_each_time() {
        let sample: serde_json::Value =
            serde_json::from_str(include_str!("../vectors/kms-answer.json")).unwrap();
        let cms = hex::decode(sample["ciphertextForRecipient"].as_str().unwrap()).unwrap();
        let sealed = Sealed::parse(&cms).unwrap();
        let unrelated = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        assert_ne!(sealed.open(&unrelated), sealed.open(&unrelated));
    }
}
