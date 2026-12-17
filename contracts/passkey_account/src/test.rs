#![cfg(test)]
//! Tests use REAL P-256 ECDSA signatures (p256 crate) over WebAuthn-formatted data:
//! sign( authenticatorData || sha256(clientDataJSON) ), exactly what a passkey does.
extern crate std;

use super::*;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use soroban_sdk::{
    auth::{ContractContext, Context},
    testutils::Address as _,
    vec, Address, Env, IntoVal, Symbol,
};
use std::{format, string::String, vec::Vec as StdVec};

const RP: &str = "passkey-sponsored-pay.pinnaclefi-app.workers.dev";

fn sk(seed: u8) -> SigningKey {
    let mut b = [seed; 32];
    b[0] = 1; // keep scalar small & valid
    SigningKey::from_bytes(&b.into()).unwrap()
}
fn pubkey(env: &Env, k: &SigningKey) -> BytesN<65> {
    let p = k.verifying_key().to_encoded_point(false);
    BytesN::from_array(env, p.as_bytes().try_into().unwrap())
}
fn rp_hash(env: &Env, rp: &str) -> BytesN<32> {
    env.crypto().sha256(&Bytes::from_slice(env, rp.as_bytes())).to_bytes()
}
fn auth_data(env: &Env, rp: &str, flags: u8) -> StdVec<u8> {
    let mut v = rp_hash(env, rp).to_array().to_vec();
    v.push(flags);
    v.extend_from_slice(&[0, 0, 0, 7]); // counter
    v
}
fn b64(payload: &[u8; 32]) -> String {
    String::from_utf8(b64url32(payload).to_vec()).unwrap()
}
fn client_data(typ: &str, challenge: &str) -> StdVec<u8> {
    format!(r#"{{"type":"{typ}","challenge":"{challenge}","origin":"https://{RP}","crossOrigin":false}}"#).into_bytes()
}

struct Case<'a> {
    key: &'a SigningKey,
    rp: &'a str,
    flags: u8,
    typ: &'a str,
    /// payload the browser was asked to sign (challenge); defaults to the real one
    challenge_for: Option<[u8; 32]>,
    high_s: bool,
}
impl<'a> Case<'a> {
    fn good(key: &'a SigningKey) -> Self {
        Case { key, rp: RP, flags: 0x05, typ: "webauthn.get", challenge_for: None, high_s: false }
    }
    fn build(&self, env: &Env, payload: &[u8; 32]) -> PasskeySig {
        let ad = auth_data(env, self.rp, self.flags);
        let ch = b64(&self.challenge_for.unwrap_or(*payload));
        let cd = client_data(self.typ, &ch);
        let cd_hash = env.crypto().sha256(&Bytes::from_slice(env, &cd)).to_bytes().to_array();
        let mut msg = ad.clone();
        msg.extend_from_slice(&cd_hash);
        let sig: Signature = self.key.sign(&msg); // sha256 + ECDSA
        let sig = sig.normalize_s().unwrap_or(sig); // low-S
        let sig = if self.high_s {
            let neg_s = -*sig.s().as_ref();
            Signature::from_scalars(sig.r().to_bytes(), neg_s.to_bytes()).unwrap()
        } else {
            sig
        };
        PasskeySig {
            public_key: pubkey(env, self.key),
            authenticator_data: Bytes::from_slice(env, &ad),
            client_data_json: Bytes::from_slice(env, &cd),
            signature: BytesN::from_array(env, &sig.to_bytes().into()),
        }
    }
}

fn setup() -> (Env, Address, SigningKey) {
    let env = Env::default();
    let k = sk(1);
    let id = env.register(PasskeyAccount, (pubkey(&env, &k), rp_hash(&env, RP)));
    (env, id, k)
}

fn ctx(env: &Env, id: &Address) -> Vec<Context> {
    vec![
        env,
        Context::Contract(ContractContext {
            contract: Address::generate(env),
            fn_name: Symbol::new(env, "transfer"),
            args: vec![env, id.into_val(env)],
        }),
    ]
}

fn check(env: &Env, id: &Address, payload: [u8; 32], sig: PasskeySig) -> Result<(), Result<Error, soroban_sdk::InvokeError>> {
    env.try_invoke_contract_check_auth::<Error>(id, &BytesN::from_array(env, &payload), sig.into_val(env), &ctx(env, id))
}

#[test]
fn b64url_matches_known_vector() {
    // 32 zero bytes -> 43 x 'A'; 0xff.. -> '_' pattern; standard-library cross-check below
    assert_eq!(b64url32(&[0u8; 32]).to_vec(), std::vec![b'A'; 43]);
    let mut p = [0u8; 32];
    for (i, b) in p.iter_mut().enumerate() { *b = (i * 7 + 3) as u8; }
    assert_eq!(b64(&p), "AwoRGB8mLTQ7QklQV15lbHN6gYiPlp2kq7K5wMfO1dw");
}

#[test]
fn good_signature_passes() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    assert_eq!(check(&env, &id, payload, Case::good(&k).build(&env, &payload)), Ok(()));
}

#[test]
fn wrong_key_rejected() {
    let (env, id, _k) = setup();
    let other = sk(2);
    let payload = [9u8; 32];
    // key not registered
    assert_eq!(check(&env, &id, payload, Case::good(&other).build(&env, &payload)), Err(Ok(Error::UnknownKey)));
    // registered public key presented, but signed by a different private key -> crypto failure
    let mut s = Case::good(&other).build(&env, &payload);
    s.public_key = pubkey(&env, &sk(1));
    assert!(check(&env, &id, payload, s).is_err());
}

#[test]
fn wrong_challenge_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let mut c = Case::good(&k);
    c.challenge_for = Some([8u8; 32]); // validly signed, but for a different transaction
    assert_eq!(check(&env, &id, payload, c.build(&env, &payload)), Err(Ok(Error::ChallengeMismatch)));
}

#[test]
fn wrong_type_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let mut c = Case::good(&k);
    c.typ = "webauthn.create";
    assert_eq!(check(&env, &id, payload, c.build(&env, &payload)), Err(Ok(Error::WrongType)));
}

#[test]
fn bad_flags_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let mut c = Case::good(&k);
    c.flags = 0x04; // user verified but not present
    assert_eq!(check(&env, &id, payload, c.build(&env, &payload)), Err(Ok(Error::UserNotPresent)));
    c.flags = 0x01; // present but not verified
    assert_eq!(check(&env, &id, payload, c.build(&env, &payload)), Err(Ok(Error::UserNotVerified)));
}

#[test]
fn wrong_rp_id_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let mut c = Case::good(&k);
    c.rp = "evil.example"; // phishing site's passkey assertion
    assert_eq!(check(&env, &id, payload, c.build(&env, &payload)), Err(Ok(Error::RpIdMismatch)));
}

#[test]
fn short_auth_data_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let mut s = Case::good(&k).build(&env, &payload);
    s.authenticator_data = s.authenticator_data.slice(0..20);
    assert_eq!(check(&env, &id, payload, s), Err(Ok(Error::BadAuthData)));
}

#[test]
fn high_s_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let mut c = Case::good(&k);
    c.high_s = true;
    assert_eq!(check(&env, &id, payload, c.build(&env, &payload)), Err(Ok(Error::HighS)));
}

#[test]
fn tampered_client_data_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let mut s = Case::good(&k).build(&env, &payload);
    // change the origin after signing: challenge/type still match but the signed hash no longer does
    let mut cd = std::vec![0u8; s.client_data_json.len() as usize];
    s.client_data_json.copy_into_slice(&mut cd);
    let n = cd.len();
    cd[n - 8] ^= 1;
    s.client_data_json = Bytes::from_slice(&env, &cd);
    assert!(check(&env, &id, payload, s).is_err());
}

#[test]
fn replay_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let s = Case::good(&k).build(&env, &payload);
    assert_eq!(check(&env, &id, payload, s.clone()), Ok(()));
    assert_eq!(check(&env, &id, payload, s), Err(Ok(Error::Replayed)));
}

#[test]
fn contract_creation_context_rejected() {
    let (env, id, k) = setup();
    let payload = [9u8; 32];
    let s = Case::good(&k).build(&env, &payload);
    let bad = vec![
        &env,
        Context::CreateContractHostFn(soroban_sdk::auth::CreateContractHostFnContext {
            executable: soroban_sdk::auth::ContractExecutable::Wasm(BytesN::from_array(&env, &[0; 32])),
            salt: BytesN::from_array(&env, &[0; 32]),
        }),
    ];
    let r = env.try_invoke_contract_check_auth::<Error>(&id, &BytesN::from_array(&env, &payload), s.into_val(&env), &bad);
    assert_eq!(r, Err(Ok(Error::UnsupportedContext)));
}

#[test]
fn add_second_passkey_then_it_can_sign_and_old_one_removed() {
    let (env, id, k1) = setup();
    let k2 = sk(2);
    let client = PasskeyAccountClient::new(&env, &id);

    // adding requires the account's own authorisation: no mocked auths -> fails
    assert!(client.try_add_passkey(&pubkey(&env, &k2)).is_err());

    env.mock_all_auths();
    client.add_passkey(&pubkey(&env, &k2));
    assert_eq!(client.passkeys().len(), 2);
    assert_eq!(client.try_add_passkey(&pubkey(&env, &k2)), Err(Ok(Error::DuplicateKey)));

    let p = [5u8; 32];
    assert_eq!(check(&env, &id, p, Case::good(&k2).build(&env, &p)), Ok(()));
    let p = [6u8; 32];
    assert_eq!(check(&env, &id, p, Case::good(&k1).build(&env, &p)), Ok(()));

    // lost device: remove the first key; it can no longer sign
    client.remove_passkey(&pubkey(&env, &k1));
    let p = [7u8; 32];
    assert_eq!(check(&env, &id, p, Case::good(&k1).build(&env, &p)), Err(Ok(Error::UnknownKey)));
    assert_eq!(check(&env, &id, p, Case::good(&k2).build(&env, &p)), Ok(()));
    // last key cannot be removed
    assert_eq!(client.try_remove_passkey(&pubkey(&env, &k2)), Err(Ok(Error::LastKey)));
    assert_eq!(client.try_remove_passkey(&pubkey(&env, &k1)), Err(Ok(Error::NoSuchKey)));
}

#[test]
fn add_passkey_is_gated_by_passkey_signature_via_set_auths() {
    // The self-call `add_passkey` yields a Context::Contract for this account; it passes
    // __check_auth only with a valid passkey signature (same path as any other call).
    let (env, id, k) = setup();
    let payload = [3u8; 32];
    let add_ctx = vec![
        &env,
        Context::Contract(ContractContext {
            contract: id.clone(),
            fn_name: Symbol::new(&env, "add_passkey"),
            args: vec![&env, pubkey(&env, &sk(2)).into_val(&env)],
        }),
    ];
    let good = Case::good(&k).build(&env, &payload);
    assert_eq!(
        env.try_invoke_contract_check_auth::<Error>(&id, &BytesN::from_array(&env, &payload), good.into_val(&env), &add_ctx),
        Ok(())
    );
    let stranger = Case::good(&sk(9)).build(&env, &[4u8; 32]);
    assert!(env
        .try_invoke_contract_check_auth::<Error>(&id, &BytesN::from_array(&env, &[4u8; 32]), stranger.into_val(&env), &add_ctx)
        .is_err());
}
