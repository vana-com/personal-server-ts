//! Single-shot HPKE for handoff shares and offline DynamoDB credentials.
use crate::wire::Refusal;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use rand::rngs::OsRng;
use zeroize::Zeroizing;

type Kem = hpke::kem::X25519HkdfSha256;
pub type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type Aead = hpke::aead::AesGcm256;
type Kdf = hpke::kdf::HkdfSha256;

pub fn seal(to: &[u8; 32], info: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, Refusal> {
    let seal = || {
        let to = <Kem as hpke::Kem>::PublicKey::from_bytes(to)?;
        hpke::single_shot_seal::<Aead, Kdf, Kem, _>(
            &OpModeS::Base,
            &to,
            info,
            plaintext,
            b"",
            &mut OsRng,
        )
    };
    let (encapsulated, sealed) = seal().map_err(|_| Refusal::Failed)?;
    Ok([&encapsulated.to_bytes()[..], &sealed].concat())
}

pub fn open(key: &PrivateKey, info: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>, Refusal> {
    let open = || {
        let (encapsulated, sealed) = sealed.split_at(32);
        let encapsulated = <Kem as hpke::Kem>::EncappedKey::from_bytes(encapsulated)?;
        let mode = OpModeR::Base;
        hpke::single_shot_open::<Aead, Kdf, Kem>(&mode, key, &encapsulated, info, sealed, b"")
    };
    if sealed.len() < 32 + 16 {
        return Err(Refusal::AuthenticationFailed);
    }
    open().map(Zeroizing::new).map_err(|_| Refusal::AuthenticationFailed)
}

pub fn new_key_pair() -> (PrivateKey, [u8; 32]) {
    let (private, public) = Kem::gen_keypair(&mut OsRng);
    (private, public.to_bytes().into())
}

pub fn derive_key_pair(ikm: &[u8; 32]) -> (PrivateKey, [u8; 32]) {
    let (private, public) = Kem::derive_keypair(ikm);
    (private, public.to_bytes().into())
}
