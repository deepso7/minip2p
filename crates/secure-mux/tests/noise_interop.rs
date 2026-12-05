use core::str::FromStr;

use minip2p_identity::{Ed25519Keypair, PeerId};
use minip2p_secure_mux::Zeroizing;
use minip2p_secure_mux::noise::{
    NoiseConfig, NoiseOutput, NoiseRole, NoiseSession, NoiseVariant, PqAuthPolicy,
};

const FIXTURE: &str = include_str!("fixtures/noise/libp2p-noise-0.46.1.txt");

#[test]
fn fixture_secrets_and_seed_are_complete() {
    for (name, byte) in [
        ("initiator_identity_secret", 11),
        ("initiator_noise_static_secret", 31),
        ("initiator_noise_rng_seed", 32),
        ("responder_identity_secret", 21),
        ("responder_static_secret", 22),
        ("responder_ephemeral_secret", 23),
    ] {
        assert_eq!(
            array(name),
            [byte; 32],
            "unexpected fixture value for {name}"
        );
    }
}

#[test]
fn responder_completes_pinned_rust_libp2p_initiator_transcript() {
    assert_eq!(value("producer"), "libp2p-noise-0.46.1");
    let expected_peer = PeerId::from_str(value("initiator_peer")).unwrap();
    let mut responder = NoiseSession::new(NoiseConfig {
        role: NoiseRole::Responder,
        identity: Ed25519Keypair::from_secret_key_bytes(array("responder_identity_secret")).into(),
        static_secret: array("responder_static_secret"),
        ephemeral_secret: array("responder_ephemeral_secret"),
        expected_peer: Some(expected_peer),
        variant: NoiseVariant::Xx,
        kem_seed: Zeroizing::new([0; 64]),
        pq_auth: PqAuthPolicy::Prefer,
        local_extensions: None,
    })
    .unwrap();
    responder.start().unwrap();
    responder.on_data(hex(value("message1"))).unwrap();
    assert_eq!(
        responder.poll_output(),
        Some(NoiseOutput::Outbound(hex(value("message2"))))
    );
    responder.on_data(hex(value("message3"))).unwrap();
    match responder.poll_output().expect("handshake completion") {
        NoiseOutput::HandshakeComplete {
            peer,
            identity_key,
            remote_extensions,
        } => {
            assert_eq!(remote_extensions, None);
            assert_eq!(peer, expected_peer);
            assert_eq!(PeerId::from_public_key(&identity_key), expected_peer);
        }
        output => panic!("expected handshake completion, got {output:?}"),
    }
}

fn value(name: &str) -> &str {
    FIXTURE
        .lines()
        .filter_map(|line| line.split_once('='))
        .find_map(|(field, value)| (field == name).then_some(value))
        .expect("fixture must contain the requested field")
}

fn array(name: &str) -> [u8; 32] {
    hex(value(name)).try_into().expect("32-byte fixture value")
}

fn hex(input: &str) -> Vec<u8> {
    assert_eq!(input.len() % 2, 0, "hex fixture has an odd length");
    input
        .as_bytes()
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let text = core::str::from_utf8(pair).expect("hex fixture contains only ASCII");
            u8::from_str_radix(text, 16).expect("hex fixture contains valid hexadecimal")
        })
        .collect()
}
