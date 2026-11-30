// Signstead selects the trust store for each connection.
use crate::error::Error;
use crate::net::tls::{CertificateInput, RootCertPolicy};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};

pub(super) fn root_store(
    custom: Option<(&CertificateInput, &[u8])>,
    policy: RootCertPolicy,
    default_roots: impl FnOnce() -> RootCertStore,
) -> Result<RootCertStore, Error> {
    let mut roots = match policy {
        RootCertPolicy::DefaultPlusCustom => default_roots(),
        RootCertPolicy::CustomOnly => RootCertStore::empty(),
    };
    if let Some((ca, data)) = custom {
        for result in CertificateDer::pem_slice_iter(data) {
            let cert =
                result.map_err(|_| Error::Tls(format!("Invalid certificate {ca}").into()))?;
            roots.add(cert).map_err(|error| Error::Tls(error.into()))?;
        }
    }
    if policy == RootCertPolicy::CustomOnly && roots.is_empty() {
        return Err(Error::Tls(
            "Exclusive TLS roots require at least one explicit CA certificate".into(),
        ));
    }
    Ok(roots)
}
