#![no_std]
//! PasskeyPay account — a Soroban custom account whose only signer type is a
//! WebAuthn passkey (P-256 / secp256r1). No seed phrase.
//!
//! `__check_auth` verifies, in order:
//!   1. the public key is one of the account's registered passkeys
//!   2. authenticatorData: long enough, rpIdHash matches, UP and UV flags set
//!   3. clientDataJSON starts with `{"type":"webauthn.get","challenge":"<b64url(payload)>"`
//!   4. the signature is low-S (Soroban's secp256r1_verify requires it)
//!   5. secp256r1 signature over sha256(authenticatorData || sha256(clientDataJSON))
//!   6. the payload was not used before (defence in depth on top of Soroban's auth nonce)
//! Only contract-invocation contexts are allowed (no contract creation).

use soroban_sdk::{
    auth::{Context, CustomAccountInterface},
    contract, contracterror, contractimpl, contracttype,
    crypto::Hash,
    Bytes, BytesN, Env, Vec,
};

#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PasskeySig {
    /// Uncompressed SEC1 public key (0x04 || X || Y) of the passkey that signed.
    pub public_key: BytesN<65>,
    /// WebAuthn `authenticatorData` exactly as returned by the authenticator.
    pub authenticator_data: Bytes,
    /// WebAuthn `clientDataJSON` exactly as returned by the browser.
    pub client_data_json: Bytes,
    /// Raw r||s (64 bytes), low-S normalised.
    pub signature: BytesN<64>,
}

#[contracttype]
#[derive(Clone)]
enum DataKey {
    Keys,
    RpIdHash,
    Used(BytesN<32>),
}

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Error {
    NotInitialized = 1,
    UnknownKey = 2,
    BadAuthData = 3,
    UserNotPresent = 4,
    UserNotVerified = 5,
    RpIdMismatch = 6,
    WrongType = 7,
    ChallengeMismatch = 8,
    HighS = 9,
    Replayed = 10,
    UnsupportedContext = 11,
    DuplicateKey = 12,
    LastKey = 13,
    NoSuchKey = 14,
}

/// Half of the P-256 group order n; s must be <= this.
const HALF_N: [u8; 32] = [
    0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa8,
];
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const TYPE_PREFIX: &[u8] = b"{\"type\":\"webauthn.get\",\"challenge\":\"";
const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
/// ~1 day of ledgers; replay marks only need to outlive the auth expiry window.
const USED_TTL: u32 = 17_280;

/// base64url (no padding) of 32 bytes -> 43 characters.
pub fn b64url32(input: &[u8; 32]) -> [u8; 43] {
    let mut out = [0u8; 43];
    let mut o = 0;
    let mut i = 0;
    while i < 30 {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | input[i + 2] as u32;
        out[o] = B64[(n >> 18) as usize & 63];
        out[o + 1] = B64[(n >> 12) as usize & 63];
        out[o + 2] = B64[(n >> 6) as usize & 63];
        out[o + 3] = B64[n as usize & 63];
        o += 4;
        i += 3;
    }
    // last 2 bytes -> 3 chars
    let n = ((input[30] as u32) << 16) | ((input[31] as u32) << 8);
    out[o] = B64[(n >> 18) as usize & 63];
    out[o + 1] = B64[(n >> 12) as usize & 63];
    out[o + 2] = B64[(n >> 6) as usize & 63];
    out
}

fn load_keys(env: &Env) -> Result<Vec<BytesN<65>>, Error> {
    env.storage().instance().get(&DataKey::Keys).ok_or(Error::NotInitialized)
}

#[contract]
pub struct PasskeyAccount;

#[contractimpl]
impl PasskeyAccount {
    /// `rp_id_hash` = sha256 of the website's domain (the WebAuthn "RP ID").
    pub fn __constructor(env: Env, passkey: BytesN<65>, rp_id_hash: BytesN<32>) {
        let mut keys: Vec<BytesN<65>> = Vec::new(&env);
        keys.push_back(passkey);
        env.storage().instance().set(&DataKey::Keys, &keys);
        env.storage().instance().set(&DataKey::RpIdHash, &rp_id_hash);
    }

    /// Recovery / second device: an existing passkey authorises a new one.
    pub fn add_passkey(env: Env, passkey: BytesN<65>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        let mut keys = load_keys(&env)?;
        if keys.contains(&passkey) {
            return Err(Error::DuplicateKey);
        }
        keys.push_back(passkey);
        env.storage().instance().set(&DataKey::Keys, &keys);
        Ok(())
    }

    /// Remove a lost device's passkey. The last passkey can never be removed.
    pub fn remove_passkey(env: Env, passkey: BytesN<65>) -> Result<(), Error> {
        env.current_contract_address().require_auth();
        let mut keys = load_keys(&env)?;
        let idx = keys.first_index_of(&passkey).ok_or(Error::NoSuchKey)?;
        if keys.len() == 1 {
            return Err(Error::LastKey);
        }
        keys.remove(idx);
        env.storage().instance().set(&DataKey::Keys, &keys);
        Ok(())
    }

    pub fn passkeys(env: Env) -> Vec<BytesN<65>> {
        env.storage().instance().get(&DataKey::Keys).unwrap_or(Vec::new(&env))
    }

    pub fn rp_id_hash(env: Env) -> Option<BytesN<32>> {
        env.storage().instance().get(&DataKey::RpIdHash)
    }
}

#[contractimpl]
impl CustomAccountInterface for PasskeyAccount {
    type Signature = PasskeySig;
    type Error = Error;

    fn __check_auth(
        env: Env,
        signature_payload: Hash<32>,
        sig: PasskeySig,
        auth_contexts: Vec<Context>,
    ) -> Result<(), Error> {
        // 0. only plain contract invocations
        for c in auth_contexts.iter() {
            if !matches!(c, Context::Contract(_)) {
                return Err(Error::UnsupportedContext);
            }
        }

        // 1. registered key
        if !load_keys(&env)?.contains(&sig.public_key) {
            return Err(Error::UnknownKey);
        }

        // 2. authenticatorData: rpIdHash(32) | flags(1) | counter(4) | ...
        let ad = &sig.authenticator_data;
        if ad.len() < 37 {
            return Err(Error::BadAuthData);
        }
        let rp: BytesN<32> = env.storage().instance().get(&DataKey::RpIdHash).ok_or(Error::NotInitialized)?;
        if ad.slice(0..32) != Bytes::from_slice(&env, &rp.to_array()) {
            return Err(Error::RpIdMismatch);
        }
        let flags = ad.get(32).unwrap();
        if flags & FLAG_UP == 0 {
            return Err(Error::UserNotPresent);
        }
        if flags & FLAG_UV == 0 {
            return Err(Error::UserNotVerified);
        }

        // 3. clientDataJSON: type + challenge (= base64url of the Soroban payload)
        let cd = &sig.client_data_json;
        let type_len = TYPE_PREFIX.len() as u32;
        let chal_len = 43u32;
        // `{"type":"webauthn.get"` is the part of the prefix before `,"challenge"`
        let type_only = Bytes::from_slice(&env, &TYPE_PREFIX[..22]);
        if cd.len() < type_len + chal_len + 1 || cd.slice(0..22) != type_only {
            return Err(Error::WrongType);
        }
        if cd.slice(22..type_len) != Bytes::from_slice(&env, &TYPE_PREFIX[22..]) {
            return Err(Error::WrongType);
        }
        let payload_arr = signature_payload.to_bytes().to_array();
        let expected = Bytes::from_slice(&env, &b64url32(&payload_arr));
        if cd.slice(type_len..type_len + chal_len) != expected || cd.get(type_len + chal_len) != Some(b'"') {
            return Err(Error::ChallengeMismatch);
        }

        // 4. low-S
        let s = sig.signature.to_array();
        if s[32..] > HALF_N[..] {
            return Err(Error::HighS);
        }

        // 5. signature over sha256(authData || sha256(clientDataJSON))
        let cd_hash = env.crypto().sha256(cd).to_bytes();
        let mut msg = ad.clone();
        msg.append(&Bytes::from_slice(&env, &cd_hash.to_array()));
        let digest = env.crypto().sha256(&msg);
        env.crypto().secp256r1_verify(&sig.public_key, &digest, &sig.signature);

        // 6. replay mark
        let used = DataKey::Used(signature_payload.to_bytes());
        if env.storage().temporary().has(&used) {
            return Err(Error::Replayed);
        }
        env.storage().temporary().set(&used, &true);
        env.storage().temporary().extend_ttl(&used, USED_TTL, USED_TTL);
        Ok(())
    }
}

#[cfg(test)]
mod test;
