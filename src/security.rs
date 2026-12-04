use crate::{Error, Result};
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use argon2::{Argon2, PasswordHash, PasswordHasher, PasswordVerifier, password_hash::SaltString};
use axum::http::{HeaderMap, header};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cookie::Cookie;
use rand::{RngCore, rngs::OsRng};
use rsa::{RsaPrivateKey, pkcs1::EncodeRsaPrivateKey, traits::PublicKeyParts};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::sync::OwnedSemaphorePermit;
use url::{Host, Position, Url};
use uuid::Uuid;

pub fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

pub fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn token() -> String {
    encode(&random::<32>())
}
pub fn digest(value: &str) -> Vec<u8> {
    Sha256::digest(value.as_bytes()).to_vec()
}
pub fn equal(a: &[u8], b: &[u8]) -> bool {
    a.ct_eq(b).into()
}

pub(crate) fn authorization_review(transaction: &str, session: &[u8]) -> String {
    encode(&digest(&format!("{transaction}.{}", encode(session))))
}

#[cfg(test)]
type PasswordWorkerGate = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);

#[cfg(test)]
pub(crate) static PASSWORD_WORKER_GATE: std::sync::Mutex<Option<PasswordWorkerGate>> =
    std::sync::Mutex::new(None);

#[cfg(test)]
pub(crate) const GATED_TEST_PASSWORD: &str = "password-worker-cancellation-gate";

#[cfg(test)]
fn pause_password_worker(password: &str) {
    if password == GATED_TEST_PASSWORD {
        let gate = PASSWORD_WORKER_GATE.lock().unwrap().take();
        if let Some((started, resume)) = gate {
            started.send(()).unwrap();
            let _ = resume.blocking_recv();
        }
    }
}

pub async fn hash(password: String, permit: OwnedSemaphorePermit) -> Result<String> {
    if password.chars().count() < 12 || password.len() > 1024 {
        return Err(Error::bad("invalid_password"));
    }
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        #[cfg(test)]
        pause_password_worker(&password);
        Argon2::default()
            .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
            .map(|hash| hash.to_string())
            .map_err(|_| Error::internal())
    })
    .await
    .map_err(|_| Error::internal())?
}

pub async fn verify(password: String, hash: String, permit: OwnedSemaphorePermit) -> Result<bool> {
    if password.len() > 1024 {
        return Ok(false);
    }
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        #[cfg(test)]
        pause_password_worker(&password);
        let hash = PasswordHash::new(&hash).map_err(|_| Error::internal())?;
        Ok(Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok())
    })
    .await
    .map_err(|_| Error::internal())?
}

pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(Cookie::split_parse)
        .filter_map(std::result::Result::ok)
        .find(|v| v.name() == name)
        .map(|v| v.value().into())
}
pub fn set_cookie(name: &str, value: &str, max_age: i64) -> String {
    format!("{name}={value}; Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age={max_age}")
}

pub(crate) fn signed_out(cookie: &str) -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        [(header::SET_COOKIE, set_cookie(cookie, "", 0))],
        axum::http::StatusCode::NO_CONTENT,
    )
        .into_response()
}

pub(crate) fn requires_browser_guard(method: &axum::http::Method) -> bool {
    use axum::http::Method;
    !matches!(*method, Method::GET | Method::HEAD)
}

pub fn guard(headers: &HeaderMap, origin: &str) -> Result<()> {
    let csrf = cookie(headers, "__Host-signstead-csrf");
    let supplied = headers.get("x-csrf-token").and_then(|v| v.to_str().ok());
    if headers.get_all(header::ORIGIN).iter().count() != 1
        || headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) != Some(origin)
    {
        return Err(Error::forbidden());
    }
    if !matches!((csrf.as_deref(), supplied), (Some(a), Some(b)) if a.len() == 43 && equal(a.as_bytes(), b.as_bytes()))
    {
        return Err(Error(axum::http::StatusCode::FORBIDDEN, "csrf_expired"));
    }
    Ok(())
}

pub fn host(raw: &str) -> Result<String> {
    let invalid = || Error::bad("invalid_host");
    if raw.contains('%') {
        return Err(invalid());
    }
    let Host::Domain(host) = Host::parse(raw.trim()).map_err(|_| invalid())? else {
        return Err(invalid());
    };
    if !dns_labels(&host) || psl::domain_str(&host).is_none() {
        return Err(invalid());
    }
    Ok(host)
}

pub(crate) fn dns_labels(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

fn https_url(raw: &str) -> Result<Url> {
    let invalid = || Error::bad("invalid_website_url");
    if raw.len() > 2048 {
        return Err(invalid());
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(invalid());
    }
    Ok(url)
}

pub fn mcp_resource_url(raw: &str) -> Result<Url> {
    let url = https_url(raw)?;
    if url.as_str() != raw
        && !(url.path() == "/"
            && url.query().is_none()
            && url.as_str().strip_suffix('/') == Some(raw))
    {
        return Err(Error::bad("invalid_website_url"));
    }
    Ok(url)
}

pub fn navigation_https_url(raw: &str) -> Result<Url> {
    let invalid = || Error::bad("invalid_website_url");
    let url = https_url(raw)?;
    if raw.contains('\\') || raw.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(invalid());
    }
    let authority_and_path = raw.strip_prefix("https://").ok_or_else(invalid)?;
    let boundary = authority_and_path
        .find(['/', '?'])
        .unwrap_or(authority_and_path.len());
    let (authority, path) = authority_and_path.split_at(boundary);
    let canonical_authority = &url[Position::BeforeHost..Position::AfterPort];
    let canonical_path = &url[Position::BeforePath..];
    let matches_authority = authority.eq_ignore_ascii_case(canonical_authority)
        || (url.port().is_none()
            && authority
                .strip_suffix(":443")
                .is_some_and(|host| host.eq_ignore_ascii_case(canonical_authority)));
    let matches_path = path == canonical_path
        || ((path.is_empty() || path.starts_with('?'))
            && canonical_path.strip_prefix('/') == Some(path));
    if !matches_authority || !matches_path {
        return Err(invalid());
    }
    Ok(url)
}

pub fn email(raw: &str) -> Result<String> {
    let normalized = raw.trim().to_lowercase();
    if normalized.len() > 254
        || normalized.chars().any(char::is_whitespace)
        || !matches!(normalized.split_once('@'), Some((a,b)) if !a.is_empty() && !b.is_empty() && !b.contains('@'))
    {
        return Err(Error::bad("invalid_email"));
    }
    Ok(normalized)
}

pub(crate) fn key_aad(version: i32, project: Uuid, kid: Uuid) -> String {
    format!("signstead:v{version}:{project}:{kid}")
}

pub async fn signing_key(
    kek: &[u8; 32],
    version: i32,
    project: Uuid,
    kid: Uuid,
) -> Result<(Vec<u8>, Value)> {
    let kek = zeroize::Zeroizing::new(*kek);
    tokio::task::spawn_blocking(move || {
        let failure = |_| Error::internal();
        let key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(failure)?;
        let der = key.to_pkcs1_der().map_err(|_| Error::internal())?;
        let envelope = seal(
            &kek,
            key_aad(version, project, kid).as_bytes(),
            der.as_bytes(),
        )?;
        let jwk = json!({"kty":"RSA","use":"sig","alg":"RS256","kid":kid,
            "n":encode(&key.n().to_bytes_be()),"e":encode(&key.e().to_bytes_be())});
        Ok((envelope, jwk))
    })
    .await
    .map_err(|_| Error::internal())?
}

pub fn decrypt(
    kek: &[u8; 32],
    version: i32,
    project: Uuid,
    kid: Uuid,
    envelope: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    open(kek, key_aad(version, project, kid).as_bytes(), envelope).map(zeroize::Zeroizing::new)
}

pub(crate) fn domain_aad(version: i32, project: Uuid, host: &str) -> String {
    format!("signstead:domain-txt:v{version}:{project}:{host}")
}

pub fn seal_domain_txt(
    kek: &[u8; 32],
    version: i32,
    project: Uuid,
    host: &str,
    value: &str,
) -> Result<Vec<u8>> {
    seal(
        kek,
        domain_aad(version, project, host).as_bytes(),
        value.as_bytes(),
    )
}

pub fn open_domain_txt(
    kek: &[u8; 32],
    version: i32,
    project: Uuid,
    host: &str,
    envelope: &[u8],
) -> Result<String> {
    let value = open(kek, domain_aad(version, project, host).as_bytes(), envelope)?;
    String::from_utf8(value).map_err(|_| Error::internal())
}

#[derive(Clone, Copy)]
pub(crate) enum SecretPurpose {
    OAuthClient,
    ApiResource,
}

#[derive(Clone, Copy)]
pub(crate) struct SecretContext {
    pub purpose: SecretPurpose,
    pub project: Uuid,
    pub id: Uuid,
    pub revision: Uuid,
}

impl SecretContext {
    fn aad(self, version: i32) -> String {
        let purpose = match self.purpose {
            SecretPurpose::OAuthClient => "oauth-client-secret",
            SecretPurpose::ApiResource => "api-resource-secret",
        };
        let Self {
            project,
            id,
            revision,
            ..
        } = self;
        format!("signstead:{purpose}:v{version}:{project}:{id}:{revision}")
    }
}

pub(crate) fn seal_secret(
    kek: &[u8; 32],
    version: i32,
    ctx: SecretContext,
    clear: &[u8],
) -> Result<Vec<u8>> {
    seal(kek, ctx.aad(version).as_bytes(), clear)
}

pub(crate) fn open_secret(
    kek: &[u8; 32],
    version: i32,
    ctx: SecretContext,
    envelope: &[u8],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    open(kek, ctx.aad(version).as_bytes(), envelope)
        .map(zeroize::Zeroizing::new)
        .map_err(|_| Error::conflict("kek_envelope_authentication_failed"))
}

pub(crate) struct SealedSecret {
    pub revision: Uuid,
    pub digest: Vec<u8>,
    pub envelope: Vec<u8>,
}

impl SealedSecret {
    pub(crate) fn generate(
        kek: &[u8; 32],
        version: i32,
        purpose: SecretPurpose,
        project: Uuid,
        id: Uuid,
    ) -> Result<Self> {
        let revision = Uuid::new_v4();
        let ctx = SecretContext {
            purpose,
            project,
            id,
            revision,
        };
        let clear = zeroize::Zeroizing::new(token());
        let digest = digest(&clear);
        let envelope = seal_secret(kek, version, ctx, clear.as_bytes())?;
        Ok(Self {
            revision,
            digest,
            envelope,
        })
    }
}

pub(crate) fn seal(kek: &[u8; 32], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>> {
    let nonce = random::<12>();
    let mut envelope = nonce.to_vec();
    envelope.extend(
        Aes256Gcm::new(kek.into())
            .encrypt((&nonce).into(), Payload { msg, aad })
            .map_err(|_| Error::internal())?,
    );
    Ok(envelope)
}

pub(crate) fn open(kek: &[u8; 32], aad: &[u8], envelope: &[u8]) -> Result<Vec<u8>> {
    let (nonce, msg) = envelope.split_at_checked(12).ok_or_else(Error::internal)?;
    Aes256Gcm::new(kek.into())
        .decrypt(nonce.into(), Payload { msg, aad })
        .map_err(|_| Error::internal())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn distinguishes_navigation_urls_from_exact_protocol_identifiers() {
        assert_eq!(
            navigation_https_url("https://WEBSITE.example.org:443")
                .ok()
                .unwrap()
                .as_str(),
            "https://website.example.org/"
        );
        assert_eq!(
            navigation_https_url("https://WEBSITE.example.org:8443/login?next=one")
                .ok()
                .unwrap()
                .as_str(),
            "https://website.example.org:8443/login?next=one"
        );
        for value in [
            " https://website.example.org",
            "https://website.example.org\\login",
            "https://website.example.org/a/../login",
            "https://website.example.org/%2e/login",
            "https://website.example.org/login#here",
            "https://user@website.example.org/login",
            "https://website.example.org/login path",
        ] {
            assert!(navigation_https_url(value).is_err(), "{value}");
        }
        for root in [
            "https://website.example.org",
            "https://website.example.org/",
        ] {
            assert!(mcp_resource_url(root).is_ok(), "{root}");
        }
        for value in [
            "https://WEBSITE.example.org",
            "https://website.example.org:443",
            "https://website.example.org/a/..",
            "https://website.example.org?x=1",
        ] {
            assert!(mcp_resource_url(value).is_err(), "{value}");
        }
    }

    #[test]
    fn requires_a_single_exact_origin_and_csrf_for_browser_writes() {
        use axum::http::Method;
        assert!(!requires_browser_guard(&Method::GET));
        assert!(!requires_browser_guard(&Method::HEAD));
        for method in [
            Method::POST,
            Method::PATCH,
            Method::PUT,
            Method::DELETE,
            Method::OPTIONS,
        ] {
            assert!(requires_browser_guard(&method));
        }
        let origin = "https://project.example.org";
        let csrf = token();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("__Host-signstead-csrf={csrf}").parse().unwrap(),
        );
        headers.insert(header::ORIGIN, origin.parse().unwrap());
        assert!(guard(&headers, origin).is_err());
        headers.insert("x-csrf-token", csrf.parse().unwrap());
        assert!(guard(&headers, origin).is_ok());
        headers.append(header::ORIGIN, origin.parse().unwrap());
        assert!(guard(&headers, origin).is_err());
        headers.insert(header::ORIGIN, "https://other.example.org".parse().unwrap());
        assert!(guard(&headers, origin).is_err());
    }

    #[test]
    fn normalizes_dns_hosts_and_rejects_url_components() {
        assert_eq!(
            host(" BÜCHER.example.org ").ok().as_deref(),
            Some("xn--bcher-kva.example.org")
        );
        for invalid in [
            "co.uk",
            "127.0.0.1",
            "0x7f000001",
            "[::1]",
            "*.example.org",
            "login.example.org:443",
            "login.example.org/path",
            "login.example.org.",
            "login%2Eexample.org",
            "-login.example.org",
        ] {
            assert!(host(invalid).is_err(), "{invalid}");
        }
    }
}

pub(crate) fn require_delivery_session(headers: &HeaderMap, session: Uuid) -> Result<()> {
    let expected = headers
        .get("x-signstead-delivery-session")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<Uuid>().ok());
    if expected != Some(session) {
        return Err(Error::conflict("security_session_changed"));
    }
    Ok(())
}
