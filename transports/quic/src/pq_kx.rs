//! Hybrid post-quantum TLS 1.3 key exchange: `X25519MLKEM768` (RFC 10024).
//!
//! One static, [`X25519_MLKEM768`], implements rustls's
//! [`SupportedKxGroup`] with RustCrypto's pure-Rust ML-KEM-768 and `ring`'s
//! X25519, so the build needs no `aws-lc-rs`. The wire layout is RFC 10024
//! §3's, ML-KEM first:
//!
//! - client share (1,216 bytes): ML-KEM-768 encapsulation key (1,184) then
//!   X25519 public key (32);
//! - server share (1,120 bytes): ML-KEM-768 ciphertext (1,088) then X25519
//!   public key (32);
//! - shared secret (64 bytes): ML-KEM-768 shared secret (32) then X25519
//!   shared secret (32).
//!
//! A client's key share also exposes its X25519 half as a
//! [`hybrid_component`](ActiveKeyExchange::hybrid_component), so when X25519
//! is also among the configured groups rustls sends it as a separate share and
//! a classical server selects X25519 without a HelloRetryRequest.
//!
//! The server checks the client's encapsulation key as FIPS 203 §7.2
//! requires (every coefficient below the modulus 3329) and rejects a bad one
//! with [`PeerMisbehaved::InvalidKeyShare`]; `ring` rejects a non-contributory
//! X25519 share. Every adapter-owned secret temporary (the ML-KEM seed, the
//! encapsulation randomness, the ML-KEM shared secret and the combined secret)
//! lives in a [`Zeroizing`] buffer, so the adapter wipes its own copies on
//! every return path, early `?` returns included, and `ml-kem`'s `zeroize`
//! feature wipes the decapsulation key on drop; upstream `ring` does not wipe
//! its internal X25519 shared-secret buffer and `ml-kem::DecapsulationKey::from_seed`
//! consumes a by-value `Seed` copy. Randomness comes from rustls's `ring`
//! provider.
//!
//! RustCrypto's `ml-kem` has not had an independent security audit; see the
//! crate README's post-quantum section for the audit policy.

use ml_kem::kem::Decapsulate;
use ml_kem::{B32, Ciphertext, DecapsulationKey, EncapsulationKey, Key, KeyExport, MlKem768, Seed};
use rustls::crypto::ring::kx_group::X25519;
use rustls::crypto::{ActiveKeyExchange, CompletedKeyExchange, SharedSecret, SupportedKxGroup};
use rustls::{Error, NamedGroup, PeerMisbehaved, ProtocolVersion};
use zeroize::Zeroizing;

/// Bytes of an ML-KEM-768 encapsulation key.
const MLKEM_EK_LEN: usize = 1184;
/// Bytes of an ML-KEM-768 ciphertext.
const MLKEM_CT_LEN: usize = 1088;
/// Bytes of an ML-KEM-768 shared secret.
const MLKEM_SS_LEN: usize = 32;
/// Bytes of an X25519 public key or shared secret.
const X25519_LEN: usize = 32;
/// Bytes of the client's `X25519MLKEM768` key share.
pub(crate) const CLIENT_SHARE_LEN: usize = MLKEM_EK_LEN + X25519_LEN;
/// Bytes of the server's `X25519MLKEM768` key share.
pub(crate) const SERVER_SHARE_LEN: usize = MLKEM_CT_LEN + X25519_LEN;
/// Bytes of the combined shared secret.
const SECRET_LEN: usize = MLKEM_SS_LEN + X25519_LEN;

/// The `X25519MLKEM768` key-exchange group (`0x11EC`).
#[derive(Debug)]
pub(crate) struct X25519MlKem768;

/// The one `X25519MLKEM768` group every QUIC config offers.
pub(crate) static X25519_MLKEM768: X25519MlKem768 = X25519MlKem768;

/// The error for a malformed or invalid peer key share.
fn invalid_share<E>(_error: E) -> Error {
    PeerMisbehaved::InvalidKeyShare.into()
}

/// Fills `buf` from the `ring` provider's CSPRNG.
fn fill_random(buf: &mut [u8]) -> Result<(), Error> {
    rustls::crypto::ring::default_provider()
        .secure_random
        .fill(buf)?;
    Ok(())
}

/// Splits a peer share of exactly `total` bytes into its ML-KEM part (`N`
/// bytes) and its X25519 part.
fn split_share<const N: usize>(share: &[u8], total: usize) -> Result<(&[u8; N], &[u8]), Error> {
    if share.len() != total {
        return Err(PeerMisbehaved::InvalidKeyShare.into());
    }
    share
        .split_first_chunk::<N>()
        .ok_or_else(|| PeerMisbehaved::InvalidKeyShare.into())
}

/// `mlkem_ss || x25519_ss`, the RFC 10024 combined secret.
fn combine(mlkem_ss: &[u8], x25519_ss: &[u8]) -> Result<SharedSecret, Error> {
    if mlkem_ss.len() != MLKEM_SS_LEN || x25519_ss.len() != X25519_LEN {
        return Err(Error::General(
            "X25519MLKEM768: unexpected component secret length".into(),
        ));
    }
    let mut combined = Zeroizing::new([0u8; SECRET_LEN]);
    let (pq, classical) = combined.split_at_mut(MLKEM_SS_LEN);
    pq.copy_from_slice(mlkem_ss);
    classical.copy_from_slice(x25519_ss);
    Ok(SharedSecret::from(combined.as_slice()))
}

/// The server half with caller-chosen encapsulation randomness `m`.
fn encapsulate(
    ek: &EncapsulationKey<MlKem768>,
    m: &B32,
    x25519_peer: &[u8],
) -> Result<CompletedKeyExchange, Error> {
    let (ct, mlkem_ss) = ek.encapsulate_deterministic(m);
    let mlkem_ss = Zeroizing::new(mlkem_ss);
    let x25519 = X25519.start_and_complete(x25519_peer)?;
    let secret = combine(mlkem_ss.as_slice(), x25519.secret.secret_bytes())?;
    let mut pub_key = Vec::with_capacity(SERVER_SHARE_LEN);
    pub_key.extend_from_slice(ct.as_slice());
    pub_key.extend_from_slice(&x25519.pub_key);
    Ok(CompletedKeyExchange {
        group: NamedGroup::X25519MLKEM768,
        pub_key,
        secret,
    })
}

impl SupportedKxGroup for X25519MlKem768 {
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let mut seed = Zeroizing::new(Seed::default());
        fill_random(seed.as_mut_slice())?;
        let x25519 = X25519.start()?;
        Ok(Box::new(ActiveX25519MlKem768::new(&seed, x25519)))
    }

    fn start_and_complete(&self, client_share: &[u8]) -> Result<CompletedKeyExchange, Error> {
        let (ek_bytes, x25519_peer) = split_share::<MLKEM_EK_LEN>(client_share, CLIENT_SHARE_LEN)?;
        let ek_bytes = Key::<EncapsulationKey<MlKem768>>::from(*ek_bytes);
        let ek = EncapsulationKey::<MlKem768>::new(&ek_bytes).map_err(invalid_share)?;
        let mut m = Zeroizing::new(B32::default());
        fill_random(m.as_mut_slice())?;
        encapsulate(&ek, &m, x25519_peer)
    }

    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }

    fn usable_for_version(&self, version: ProtocolVersion) -> bool {
        version == ProtocolVersion::TLSv1_3
    }
}

/// A client's in-flight `X25519MLKEM768` key share.
struct ActiveX25519MlKem768 {
    /// Zeroized on drop by `ml-kem`.
    dk: DecapsulationKey<MlKem768>,
    x25519: Box<dyn ActiveKeyExchange>,
    /// `ek || x25519_pub`, the share sent in the ClientHello.
    combined_pub_key: Vec<u8>,
}

impl ActiveX25519MlKem768 {
    fn new(seed: &Seed, x25519: Box<dyn ActiveKeyExchange>) -> Self {
        let dk = DecapsulationKey::<MlKem768>::from_seed(*seed);
        let mut combined_pub_key = Vec::with_capacity(CLIENT_SHARE_LEN);
        combined_pub_key.extend_from_slice(dk.encapsulation_key().to_bytes().as_slice());
        combined_pub_key.extend_from_slice(x25519.pub_key());
        Self {
            dk,
            x25519,
            combined_pub_key,
        }
    }
}

impl ActiveKeyExchange for ActiveX25519MlKem768 {
    fn complete(self: Box<Self>, server_share: &[u8]) -> Result<SharedSecret, Error> {
        let (ct_bytes, x25519_peer) = split_share::<MLKEM_CT_LEN>(server_share, SERVER_SHARE_LEN)?;
        let ct = Ciphertext::<MlKem768>::from(*ct_bytes);
        let mlkem_ss = Zeroizing::new(self.dk.decapsulate(&ct));
        let x25519_ss = self.x25519.complete(x25519_peer)?;
        combine(mlkem_ss.as_slice(), x25519_ss.secret_bytes())
    }

    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((
            NamedGroup::X25519,
            self.combined_pub_key.get(MLKEM_EK_LEN..)?,
        ))
    }

    fn complete_hybrid_component(
        self: Box<Self>,
        peer_pub_key: &[u8],
    ) -> Result<SharedSecret, Error> {
        self.x25519.complete(peer_pub_key)
    }

    fn pub_key(&self) -> &[u8] {
        &self.combined_pub_key
    }

    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NIST ACVP ML-KEM-768 vectors (`usnistgov/ACVP-Server`,
    /// `ML-KEM-keyGen-FIPS203` and `ML-KEM-encapDecap-FIPS203`), one
    /// `name hex` pair per line.
    const ACVP: &str = include_str!("../tests/fixtures/mlkem768-acvp.txt");

    fn vector(name: &str) -> Vec<u8> {
        let hex = ACVP
            .lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
            .unwrap_or_else(|| panic!("no vector {name}"));
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(hex.get(i..i + 2).expect("pair"), 16).expect("hex"))
            .collect()
    }

    fn ek_key(bytes: &[u8]) -> Key<EncapsulationKey<MlKem768>> {
        Key::<EncapsulationKey<MlKem768>>::try_from(bytes).expect("ek length")
    }

    fn client_share(seed: &Seed) -> ActiveX25519MlKem768 {
        ActiveX25519MlKem768::new(seed, X25519.start().expect("x25519"))
    }

    fn is_invalid_share(result: Result<impl Sized, Error>) -> bool {
        matches!(
            result.map(|_| ()),
            Err(Error::PeerMisbehaved(PeerMisbehaved::InvalidKeyShare))
        )
    }

    #[test]
    fn keygen_matches_the_acvp_vector_and_leads_the_client_share() {
        let mut seed = vector("keygen_d");
        seed.extend(vector("keygen_z"));
        let seed = Seed::try_from(seed.as_slice()).expect("seed");
        let active = client_share(&seed);
        let ek = vector("keygen_ek");
        assert_eq!(active.combined_pub_key.len(), CLIENT_SHARE_LEN);
        assert_eq!(
            active.combined_pub_key.get(..MLKEM_EK_LEN),
            Some(ek.as_slice())
        );
        assert_eq!(
            active.combined_pub_key.get(MLKEM_EK_LEN..),
            Some(active.x25519.pub_key())
        );
        assert_eq!(
            active.hybrid_component(),
            Some((NamedGroup::X25519, active.x25519.pub_key()))
        );
    }

    #[test]
    fn encapsulation_matches_the_acvp_vector_and_leads_the_server_share() {
        let ek = EncapsulationKey::<MlKem768>::new(&ek_key(&vector("encap_ek"))).expect("ek");
        let m = B32::try_from(vector("encap_m").as_slice()).expect("m");
        let x25519_client = X25519.start().expect("x25519");
        let completed = encapsulate(&ek, &m, x25519_client.pub_key()).expect("encapsulate");
        assert_eq!(completed.group, NamedGroup::X25519MLKEM768);
        assert_eq!(completed.pub_key.len(), SERVER_SHARE_LEN);
        assert_eq!(
            completed.pub_key.get(..MLKEM_CT_LEN),
            Some(vector("encap_c").as_slice())
        );
        let secret = completed.secret.secret_bytes();
        assert_eq!(secret.len(), SECRET_LEN);
        assert_eq!(
            secret.get(..MLKEM_SS_LEN),
            Some(vector("encap_k").as_slice())
        );
        let x25519_peer = completed.pub_key.get(MLKEM_CT_LEN..).expect("x25519 share");
        let x25519_ss = x25519_client.complete(x25519_peer).expect("x25519 ss");
        assert_eq!(secret.get(MLKEM_SS_LEN..), Some(x25519_ss.secret_bytes()));
    }

    #[test]
    #[expect(
        deprecated,
        reason = "ACVP decapsulation vectors carry expanded decapsulation keys"
    )]
    fn decapsulation_matches_the_acvp_vectors_including_implicit_rejection() {
        for case in ["decap_valid", "decap_reject"] {
            let dk_bytes = vector(&format!("{case}_dk"));
            let dk_bytes =
                ml_kem::ExpandedDecapsulationKey::<MlKem768>::try_from(dk_bytes.as_slice())
                    .expect("dk length");
            let dk = DecapsulationKey::<MlKem768>::from_expanded(&dk_bytes).expect("dk");
            let ct = Ciphertext::<MlKem768>::try_from(vector(&format!("{case}_c")).as_slice())
                .expect("ct length");
            assert_eq!(
                dk.decapsulate(&ct).as_slice(),
                vector(&format!("{case}_k")).as_slice(),
                "{case}"
            );
        }
    }

    #[test]
    fn the_acvp_encapsulation_key_checks_hold() {
        EncapsulationKey::<MlKem768>::new(&ek_key(&vector("ekcheck_valid_ek")))
            .expect("a valid encapsulation key");
        EncapsulationKey::<MlKem768>::new(&ek_key(&vector("ekcheck_invalid_ek")))
            .expect_err("a coefficient at or above the modulus");
    }

    fn valid_client_share() -> Vec<u8> {
        let seed = Seed::try_from([7u8; 64].as_slice()).expect("seed");
        client_share(&seed).combined_pub_key
    }

    #[test]
    fn a_coefficient_at_or_above_the_modulus_is_an_invalid_key_share() {
        let mut share = valid_client_share();
        X25519_MLKEM768
            .start_and_complete(&share)
            .expect("the unmodified share");
        if let [b0, b1, ..] = share.as_mut_slice() {
            *b0 = 0xff;
            *b1 |= 0x0f;
        }
        assert!(is_invalid_share(X25519_MLKEM768.start_and_complete(&share)));

        let mut share = vector("ekcheck_invalid_ek");
        share.extend_from_slice(X25519.start().expect("x25519").pub_key());
        assert!(is_invalid_share(X25519_MLKEM768.start_and_complete(&share)));
    }

    #[test]
    fn wrong_share_lengths_are_invalid_key_shares() {
        let share = valid_client_share();
        for len in [0, 32, MLKEM_EK_LEN, CLIENT_SHARE_LEN - 1] {
            let short = share.get(..len).expect("prefix");
            assert!(
                is_invalid_share(X25519_MLKEM768.start_and_complete(short)),
                "{len}"
            );
        }
        let mut long = share.clone();
        long.push(0);
        assert!(is_invalid_share(X25519_MLKEM768.start_and_complete(&long)));

        let server = X25519_MLKEM768.start_and_complete(&share).expect("server");
        for len in [
            0,
            32,
            MLKEM_CT_LEN,
            SERVER_SHARE_LEN - 1,
            SERVER_SHARE_LEN + 1,
        ] {
            let mut reply = server.pub_key.clone();
            reply.resize(len, 0);
            let client = X25519_MLKEM768.start().expect("client");
            assert!(is_invalid_share(client.complete(&reply)), "{len}");
        }
    }

    #[test]
    fn a_non_contributory_x25519_share_is_refused() {
        let mut share = valid_client_share();
        if let Some(x25519) = share.get_mut(MLKEM_EK_LEN..) {
            x25519.fill(0);
        }
        X25519_MLKEM768
            .start_and_complete(&share)
            .map(|_| ())
            .expect_err("an all-zero X25519 share");

        let client = X25519_MLKEM768.start().expect("client");
        let mut reply = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server")
            .pub_key;
        if let Some(x25519) = reply.get_mut(MLKEM_CT_LEN..) {
            x25519.fill(0);
        }
        client
            .complete(&reply)
            .map(|_| ())
            .expect_err("an all-zero X25519 share");
    }

    #[test]
    fn client_and_server_agree_on_the_combined_secret() {
        let client = X25519_MLKEM768.start().expect("client");
        assert_eq!(client.group(), NamedGroup::X25519MLKEM768);
        assert_eq!(client.pub_key().len(), CLIENT_SHARE_LEN);
        let server = X25519_MLKEM768
            .start_and_complete(client.pub_key())
            .expect("server");
        let client_secret = client.complete(&server.pub_key).expect("client secret");
        assert_eq!(client_secret.secret_bytes(), server.secret.secret_bytes());
        assert_eq!(client_secret.secret_bytes().len(), SECRET_LEN);
    }

    #[test]
    fn the_hybrid_component_completes_a_classical_x25519_exchange() {
        let client = X25519_MLKEM768.start().expect("client");
        let (group, x25519_share) = client.hybrid_component().expect("component");
        assert_eq!(group, NamedGroup::X25519);
        let server = X25519.start_and_complete(x25519_share).expect("server");
        let secret = client
            .complete_hybrid_component(&server.pub_key)
            .expect("client");
        assert_eq!(secret.secret_bytes(), server.secret.secret_bytes());
    }

    #[test]
    fn the_group_is_tls13_only() {
        assert_eq!(X25519_MLKEM768.name(), NamedGroup::X25519MLKEM768);
        assert!(X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_3));
        assert!(!X25519_MLKEM768.usable_for_version(ProtocolVersion::TLSv1_2));
        assert!(X25519_MLKEM768.ffdhe_group().is_none());
    }
}
