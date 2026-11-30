// Compile the vendored root selector itself. Only the default roots supplied to it
// are synthetic here. The production validator uses its existing WebPKI roots.
mod error {
    pub use sqlx::Error;
}
mod net {
    pub use sqlx_core::net::tls;
}
#[path = "../vendor/sqlx-core-0.8.6/src/net/tls/root_store.rs"]
mod root_store;

use rustls::RootCertStore;
use rustls::client::{WebPkiServerVerifier, danger::ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime, pem::PemObject};
use sqlx_core::net::tls::{CertificateInput, RootCertPolicy};
use std::sync::Arc;
use std::time::Duration;

const CA_A: &[u8] = include_bytes!("fixtures/sqlx-roots/ca-a.pem");
const CA_B: &[u8] = include_bytes!("fixtures/sqlx-roots/ca-b.pem");
const LEAF_A: &[u8] = include_bytes!("fixtures/sqlx-roots/leaf-a.pem");
const LEAF_B: &[u8] = include_bytes!("fixtures/sqlx-roots/leaf-b.pem");
const HOST: &str = "recovery-db.test";

fn default_store() -> RootCertStore {
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from_pem_slice(CA_B).unwrap())
        .unwrap();
    store
}

fn accepts(store: RootCertStore, leaf: &[u8], hostname: &str) -> bool {
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(store),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .unwrap();
    let leaf = CertificateDer::from_pem_slice(leaf).unwrap();
    let hostname = ServerName::try_from(hostname).unwrap();
    // 2027-01-01 lies within both synthetic certificates' validity windows.
    let time = UnixTime::since_unix_epoch(Duration::from_secs(1_798_761_600));
    verifier
        .verify_server_cert(&leaf, &[], &hostname, &[], time)
        .is_ok()
}

#[test]
fn ordinary_roots_are_additive_and_recovery_roots_are_exclusive() {
    use RootCertPolicy::{CustomOnly, DefaultPlusCustom};
    use root_store::root_store;

    let input = CertificateInput::Inline(CA_A.to_vec());
    let ordinary = || root_store(None, DefaultPlusCustom, default_store).unwrap();
    let additive = || root_store(Some((&input, CA_A)), DefaultPlusCustom, default_store).unwrap();
    let recovery = || root_store(Some((&input, CA_A)), CustomOnly, default_store).unwrap();
    assert!(accepts(ordinary(), LEAF_B, HOST));
    assert!(!accepts(ordinary(), LEAF_A, HOST));
    assert!(accepts(additive(), LEAF_A, HOST));
    assert!(accepts(additive(), LEAF_B, HOST));
    assert!(accepts(recovery(), LEAF_A, HOST));
    assert!(!accepts(recovery(), LEAF_B, HOST));
    assert!(!accepts(recovery(), LEAF_A, "other.test"));
}

#[test]
fn recovery_rejects_missing_invalid_and_empty_explicit_roots() {
    use RootCertPolicy::CustomOnly;
    use root_store::root_store;

    assert!(root_store(None, CustomOnly, default_store).is_err());
    for bytes in [
        b"".as_slice(),
        b"-----BEGIN CERTIFICATE-----\ninvalid!\n-----END CERTIFICATE-----\n",
        b"-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n",
    ] {
        let input = CertificateInput::Inline(bytes.to_vec());
        assert!(root_store(Some((&input, bytes)), CustomOnly, default_store).is_err());
    }
}
