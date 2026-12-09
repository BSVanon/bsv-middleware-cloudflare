//! A certificate response this crate builds is received whole by a bsv-rs
//! `Peer`: its intake (every nonce of the message in its canonical form and
//! length), the signature over the session, and the certificates against the
//! peer's requested set.

use bsv_middleware_core::auth::{build_certificate_response, SessionBinding};
use bsv_sdk::auth::certificates::CERTIFICATE_FIELD_ENCRYPTION_PROTOCOL;
use bsv_sdk::auth::transports::MockTransport;
use bsv_sdk::auth::utils::create_nonce;
use bsv_sdk::auth::{
    Certificate, Peer, PeerOptions, PeerSession, RequestedCertificateSet, SessionManager,
    VerifiableCertificate,
};
use bsv_sdk::primitives::{to_base64, PrivateKey, SymmetricKey};
use bsv_sdk::wallet::types::Outpoint;
use bsv_sdk::wallet::{Counterparty, KeyDeriver, ProtoWallet, Protocol, SecurityLevel};

fn key(scalar: u8) -> PrivateKey {
    let mut bytes = [0; 32];
    bytes[31] = scalar;
    PrivateKey::from_bytes(&bytes).unwrap()
}

const SERVER: u8 = 42;
const CLIENT: u8 = 69;
const CERTIFIER: u8 = 23;

/// A certificate of the server's identity, one field revealed to the
/// client by its keyring, signed by the certifier.
fn certificate() -> VerifiableCertificate {
    let (subject, verifier, certifier) = (key(SERVER), key(CLIENT), key(CERTIFIER));
    let mut cert = Certificate::new(
        [1; 32],
        [2; 32],
        subject.public_key(),
        certifier.public_key(),
    );
    cert.set_revocation_outpoint(Some(Outpoint::new(
        bsv_sdk::Txid::from_display_bytes([0; 32]),
        0,
    )));
    let field_key = SymmetricKey::from_bytes(&[7; 32]).unwrap();
    let ciphertext = field_key.encrypt_with_iv(&[17; 32], b"alice").unwrap();
    cert.set_field("name", to_base64(&ciphertext));
    let key_id = Certificate::get_field_encryption_key_id_verifiable("name", &cert.serial_number);
    let wrapping_key = KeyDeriver::new(Some(subject))
        .derive_symmetric_key(
            &Protocol::new(
                SecurityLevel::Counterparty,
                CERTIFICATE_FIELD_ENCRYPTION_PROTOCOL,
            ),
            &key_id,
            &Counterparty::Other(verifier.public_key()),
        )
        .unwrap();
    let wrapped = wrapping_key
        .encrypt_with_iv(&[27; 32], field_key.as_bytes())
        .unwrap();
    cert.sign(&certifier).unwrap();
    VerifiableCertificate::new(cert, [("name".to_string(), to_base64(&wrapped))])
}

#[tokio::test]
async fn a_certificate_response_this_crate_builds_is_received_by_a_bsv_rs_peer() {
    let server = ProtoWallet::new(Some(key(SERVER)));
    let client = ProtoWallet::new(Some(key(CLIENT)));
    let server_nonce = create_nonce(&server, None, None).await.unwrap();
    let client_nonce = create_nonce(&client, None, None).await.unwrap();

    // The server's side of the session, as the handshake left it.
    let binding = SessionBinding {
        session_nonce: server_nonce.clone(),
        peer_identity_key: key(CLIENT).public_key().to_hex(),
        peer_nonce: Some(client_nonce.clone()),
    };
    let cert = certificate();
    let response = build_certificate_response(&server, &binding, vec![cert.clone()]).unwrap();
    let initial_nonce = response.initial_nonce.clone();

    // The client: a bsv-rs peer that asked for this certificate, its session
    // with the server authenticated.
    let mut policy = RequestedCertificateSet::new();
    policy.add_certifier(key(CERTIFIER).public_key().to_hex());
    policy.add_type(cert.certificate.type_base64(), vec!["name".to_string()]);
    let mut sessions = SessionManager::new();
    let mut session = PeerSession::with_nonce(client_nonce);
    session.is_authenticated = true;
    session.peer_nonce = Some(server_nonce.clone());
    session.peer_identity_key = Some(key(SERVER).public_key());
    sessions.add_session(session).unwrap();
    let peer = Peer::new(
        PeerOptions::new(client, MockTransport::new())
            .with_certificates_to_request(Some(policy))
            .with_session_manager(Some(sessions))
            .with_auto_persist_last_session(false),
    );

    peer.handle_incoming_message(response).await.unwrap();
    assert_eq!(initial_nonce, Some(server_nonce));
}
