#[path = "account_security.rs"]
mod account_security;

use crate::*;
use axum::{Extension, routing::post};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use security::{digest, token};
use sqlx::types::Json as Stored;
use webauthn_rs::prelude::*;

use account_security::{SessionContext, check_session};

const MAX_KEYS: usize = 8;
const MAX_NAME_LENGTH: usize = 100;

pub fn router(prefix: &str) -> Router<App> {
    let routes = Router::new()
        .route("/reauthenticate", post(reauthenticate))
        .route("/passkeys", get(list))
        .route("/sessions/revoke", post(account_security::revoke_session))
        .route("/password", post(account_security::change_password))
        .route("/passkeys/register/start", post(register_start))
        .route("/passkeys/register/finish", post(register_finish))
        .route("/passkeys/assert/start", post(assert_start))
        .route("/passkeys/assert/finish", post(assert_finish))
        .route("/passkeys/change", post(change));
    Router::new().nest(prefix, routes)
}

#[derive(Clone)]
enum Scope {
    Console,
    Project(Box<Project>),
}

impl From<Option<Extension<Project>>> for Scope {
    fn from(value: Option<Extension<Project>>) -> Self {
        match value {
            Some(Extension(project)) => Self::Project(Box::new(project)),
            None => Self::Console,
        }
    }
}

impl Scope {
    fn project(&self) -> Option<Uuid> {
        match self {
            Self::Console => None,
            Self::Project(project) => Some(project.id),
        }
    }

    fn id(&self) -> Uuid {
        self.project().unwrap_or_else(Uuid::nil)
    }

    fn rp<'a>(&'a self, app: &'a App) -> Result<&'a str> {
        match self {
            Self::Console => Ok(&app.0.admin),
            Self::Project(project) => project.host.as_deref().ok_or_else(Error::missing),
        }
    }

    fn webauthn(&self, app: &App) -> Result<Webauthn> {
        let rp = self.rp(app)?;
        let origin = Url::parse(&format!("https://{rp}")).map_err(|_| Error::internal())?;
        WebauthnBuilder::new(rp, &origin)
            .map_err(|_| Error::internal())?
            .rp_name("Signstead")
            .allow_subdomains(false)
            .allow_any_port(false)
            .build()
            .map_err(|_| Error::internal())
    }

    async fn lock(&self, app: &App) -> Result<Tx<'static>> {
        match self {
            Self::Console => {
                let mut tx = app.0.db.begin().await?;
                console::authority_lock(&mut tx, true).await?;
                Ok(tx)
            }
            Self::Project(project) => project::changing_session(app, project).await,
        }
    }

    async fn read_project(&self, app: &App) -> Result<Tx<'static>> {
        match self {
            Self::Project(project) => project::active(app, project).await,
            Self::Console => {
                let mut tx = app.0.db.begin().await?;
                console::authority_lock(&mut tx, false).await?;
                Ok(tx)
            }
        }
    }

    async fn password_transaction(&self, app: &App, confirm: bool) -> Result<Tx<'static>> {
        match self {
            Self::Console => {
                let mut tx = app.0.db.begin().await?;
                console::authority_lock(&mut tx, false).await?;
                Ok(tx)
            }
            Self::Project(project) if confirm => project::changing_session(app, project).await,
            Self::Project(project) => project::active(app, project).await,
        }
    }

    fn session_digest(&self, headers: &HeaderMap) -> Option<Vec<u8>> {
        security::cookie(headers, self.cookie_name()).map(|value| digest(&value))
    }

    fn audit_actor(&self, user_id: Uuid) -> AuditActor {
        match self {
            Self::Console => AuditActor::Instance(user_id),
            Self::Project(project) => AuditActor::project(project.id, user_id),
        }
    }

    async fn actor(
        &self,
        tx: &mut Tx<'_>,
        headers: &HeaderMap,
        recent: bool,
    ) -> Result<(Uuid, String)> {
        match self {
            Self::Console => console::actor(tx, headers, recent).await,
            Self::Project(project) => {
                let (id, session) = project::session(tx, headers, project.id)
                    .await?
                    .ok_or_else(Error::unauthorized)?;
                let (email, fresh): (String, bool) = sqlx::query_as(
                    "SELECT u.email,s.authenticated_at>clock_timestamp()-interval '10 minutes'
                     FROM project_sessions s JOIN project_users u ON (s.project_id,s.user_id)=(u.project_id,u.id)
                     WHERE s.project_id=$1 AND s.digest=$2")
                    .bind(project.id).bind(session).fetch_one(&mut **tx).await?;
                if recent && !fresh {
                    return Err(Error::bad("recent_login_required"));
                }
                Ok((id, email))
            }
        }
    }

    async fn by_email(&self, tx: &mut Tx<'_>, email: &str) -> Result<Option<Uuid>> {
        match self {
            Self::Console => Ok(sqlx::query_scalar(
                "SELECT id FROM console_users WHERE email=$1 AND disabled_at IS NULL",
            )
            .bind(email)
            .fetch_optional(&mut **tx)
            .await?),
            Self::Project(project) => Ok(sqlx::query_scalar(
                "SELECT id FROM project_users WHERE email=$1 AND project_id=$2 AND disabled_at IS NULL",
            )
            .bind(email)
            .bind(project.id)
            .fetch_optional(&mut **tx)
            .await?),
        }
    }

    async fn confirm(&self, tx: &mut Tx<'_>, headers: &HeaderMap) -> Result<()> {
        let proof = self
            .session_digest(headers)
            .ok_or_else(Error::unauthorized)?;
        let update = match self {
            Self::Console => sqlx::query("UPDATE console_sessions SET authenticated_at=clock_timestamp() WHERE digest=$1 AND expires_at>clock_timestamp()")
                .bind(proof).execute(&mut **tx).await?,
            Self::Project(project) => sqlx::query("UPDATE project_sessions SET authenticated_at=clock_timestamp() WHERE digest=$1 AND project_id=$2 AND expires_at>clock_timestamp()")
                .bind(proof).bind(project.id).execute(&mut **tx).await?,
        };
        if update.rows_affected() != 1 {
            return Err(Error::unauthorized());
        }
        Ok(())
    }
}

pub(crate) async fn has_keys(
    tx: &mut Tx<'_>,
    project: Option<Uuid>,
    rp: &str,
    user: Uuid,
) -> Result<bool> {
    let scope = project.unwrap_or_else(Uuid::nil);
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM passkeys WHERE scope=$1 AND rp=$2 AND user_id=$3)",
    )
    .bind(scope)
    .bind(rp)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?)
}

async fn keys(tx: &mut Tx<'_>, scope: Uuid, rp: &str, user: Uuid) -> Result<Vec<Vec<u8>>> {
    Ok(sqlx::query_scalar(
        "SELECT credential_id FROM passkeys WHERE scope=$1 AND rp=$2 AND user_id=$3 ORDER BY id",
    )
    .bind(scope)
    .bind(rp)
    .bind(user)
    .fetch_all(&mut **tx)
    .await?)
}

fn browser(headers: &HeaderMap) -> Result<Vec<u8>> {
    security::cookie(headers, "__Host-signstead-csrf")
        .filter(|value| value.len() == 43)
        .map(|value| digest(&value))
        .ok_or_else(invalid)
}

fn invalid() -> Error {
    Error::bad("passkey_invalid")
}

fn json_error(_: serde_json::Error) -> Error {
    Error::internal()
}

const REGISTER: &str = "register";
const EMAIL: &str = "email";
const DISCOVER: &str = "discover";
const REAUTH: &str = "reauthenticate";

struct Ceremony {
    user: Option<Uuid>,
    purpose: &'static str,
    state: Value,
}

async fn store(
    tx: &mut Tx<'_>,
    scope: &Scope,
    app: &App,
    headers: &HeaderMap,
    ceremony: Ceremony,
    options: Value,
) -> Result<Json<Value>> {
    // Serialized ceremony state stays on the server. The browser gets only an
    // opaque lookup token and the public challenge options.
    let id = token();
    sqlx::query("INSERT INTO passkey_ceremonies(digest,scope,rp,browser_digest,session_digest,user_id,purpose,state)
                 VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(digest(&id)).bind(scope.id()).bind(scope.rp(app)?).bind(browser(headers)?)
        .bind(scope.session_digest(headers)).bind(ceremony.user).bind(ceremony.purpose).bind(ceremony.state)
        .execute(&mut **tx).await?;
    Ok(Json(json!({"id":id,"publicKey":options})))
}

#[derive(sqlx::FromRow)]
struct Pending {
    user_id: Option<Uuid>,
    purpose: String,
    state: Value,
    started: String,
}

async fn take(
    tx: &mut Tx<'_>,
    scope: &Scope,
    app: &App,
    headers: &HeaderMap,
    id: &str,
    register: bool,
) -> Result<Pending> {
    if id.len() != 43 {
        return Err(invalid());
    }
    sqlx::query_as("DELETE FROM passkey_ceremonies WHERE digest=$1 AND scope=$2 AND rp=$3 AND browser_digest=$4
                    AND session_digest IS NOT DISTINCT FROM $5 AND (purpose='register')=$6 AND expires_at>clock_timestamp()
                    RETURNING user_id,purpose,state,created_at::text AS started")
        .bind(digest(id)).bind(scope.id()).bind(scope.rp(app)?).bind(browser(headers)?)
        .bind(scope.session_digest(headers)).bind(register).fetch_optional(&mut **tx).await?.ok_or_else(invalid)
}

// Refused assertions consume their challenge in the same transaction as the
// project and account checks. Storage failures still roll back.
async fn refuse<T>(tx: Tx<'_>, error: Error) -> Result<T> {
    if error.0.is_client_error() {
        tx.commit().await?;
    }
    Err(error)
}

async fn list(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let scope = Scope::from(scope);
    let mut tx = scope.read_project(&app).await?;
    let (id, email) = scope.actor(&mut tx, &headers, false).await?;
    let keys: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',id,'name',name) FROM passkeys
                   WHERE scope=$1 AND rp=$2 AND user_id=$3 ORDER BY name,id",
    )
    .bind(scope.id())
    .bind(scope.rp(&app)?)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let sessions = account_security::sessions(&scope, &mut tx, &headers, id).await?;
    let mut result = json!({"account":{"id":id,"email":email},"keys":keys,"sessions":sessions});
    if let Some(project) = scope.project() {
        let role: String =
            sqlx::query_scalar("SELECT role FROM project_users WHERE (project_id,id)=($1,$2)")
                .bind(project)
                .bind(id)
                .fetch_one(&mut *tx)
                .await?;
        result["role"] = json!(role);
    }
    tx.commit().await?;
    Ok(Json(result))
}

pub(crate) fn check_account(actual: Uuid, expected: Uuid) -> Result<()> {
    if actual != expected {
        return Err(Error::conflict("passkey_account_changed"));
    }
    Ok(())
}

async fn register_start(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<SessionContext>,
) -> Result<Json<Value>> {
    let scope = Scope::from(scope);
    let mut tx = scope.read_project(&app).await?;
    let (user, email) = input.actor(&scope, &mut tx, &headers, true).await?;
    app.limit(scope.project(), "passkey.register", &user.to_string())?;
    let existing = keys(&mut tx, scope.id(), scope.rp(&app)?, user).await?;
    if existing.len() >= MAX_KEYS {
        return Err(Error::bad("passkey_limit"));
    }
    let display_name = match scope.project() {
        Some(project) => project_profile::read(&mut tx, project, user)
            .await?
            .display_name
            .unwrap_or_else(|| email.clone()),
        None => email.clone(),
    };
    let (options, state) = scope
        .webauthn(&app)?
        .start_passkey_registration(user, &email, &display_name, Some(existing))
        .map_err(|_| Error::internal())?;
    let mut options = serde_json::to_value(options).map_err(json_error)?;
    // Require discoverable credentials in the browser while retaining the
    // library's standard, unattested Passkey policy with mandatory UV.
    options["publicKey"]["authenticatorSelection"]["residentKey"] = json!("required");
    options["publicKey"]["authenticatorSelection"]["requireResidentKey"] = json!(true);
    let response = store(
        &mut tx,
        &scope,
        &app,
        &headers,
        Ceremony {
            user: Some(user),
            purpose: REGISTER,
            state: serde_json::to_value(state).map_err(json_error)?,
        },
        options["publicKey"].take(),
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

#[derive(Deserialize)]
struct Registration {
    #[serde(flatten)]
    context: SessionContext,
    id: String,
    #[serde(default)]
    name: Option<String>,
    credential: RegisterPublicKeyCredential,
}

fn name(raw: &str) -> Result<&str> {
    registration_name(Some(raw))?.ok_or_else(|| Error::bad("invalid_name"))
}

fn registration_name(raw: Option<&str>) -> Result<Option<&str>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if raw.chars().count() > MAX_NAME_LENGTH || raw.chars().any(char::is_control) {
        return Err(Error::bad("invalid_name"));
    }
    let label = raw.trim();
    Ok((!label.is_empty()).then_some(label))
}

fn attestation_aaguid(object: &[u8]) -> Option<Uuid> {
    #[derive(Deserialize)]
    struct Attestation<'a> {
        #[serde(rename = "authData", borrow)]
        auth_data: &'a [u8],
    }

    let data = serde_cbor_2::from_slice::<Attestation<'_>>(object)
        .ok()?
        .auth_data;
    // The AT flag marks attested credential data after the RP hash, flags and counter.
    if data.get(32)? & 0x40 == 0 {
        return None;
    }
    Uuid::from_slice(data.get(37..53)?).ok()
}

fn authenticator_name(id: Uuid) -> Option<&'static str> {
    // https://github.com/passkeydeveloper/passkey-authenticator-aaguids
    use uuid::uuid;
    const PROVIDERS: &[(Uuid, &str)] = &[
        (
            uuid!("fbfc3007-154e-4ecc-8c0b-6e020557d7bd"),
            "Apple Passwords",
        ),
        (
            uuid!("dd4ec289-e01d-41c9-bb89-70fa845d4bf2"),
            "iCloud Keychain (Managed)",
        ),
        (
            uuid!("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"),
            "Google Password Manager",
        ),
        (
            uuid!("9ddd1817-af5a-4672-a2b9-3e3dd95000a9"),
            "Windows Hello",
        ),
        (
            uuid!("08987058-cadc-4b81-b6e1-30de50dcbe96"),
            "Windows Hello",
        ),
        (
            uuid!("6028b017-b1d4-4c02-b4b3-afcdafc96bb2"),
            "Windows Hello",
        ),
        (uuid!("bada5566-a7aa-401f-bd96-45619a55120d"), "1Password"),
        (uuid!("d548826e-79b4-db40-a3d8-11116f7e8349"), "Bitwarden"),
        (uuid!("50726f74-6f6e-5061-7373-50726f746f6e"), "Proton Pass"),
        (uuid!("531126d6-e717-415c-9320-3d9aa6981239"), "Dashlane"),
        (
            uuid!("53414d53-554e-4700-0000-000000000000"),
            "Samsung Pass",
        ),
        (
            uuid!("adce0002-35bc-c60a-648b-0b25f1f05503"),
            "Chrome on macOS",
        ),
        (uuid!("fdb141b2-5d84-443e-8a35-4698c205a502"), "KeePassXC"),
    ];
    PROVIDERS
        .iter()
        .find_map(|&(aaguid, label)| (aaguid == id).then_some(label))
}

fn transport_name(transports: &[impl AsRef<str>]) -> Option<&'static str> {
    if transports.is_empty() {
        None
    } else if transports
        .iter()
        .all(|transport| matches!(transport.as_ref(), "usb" | "nfc" | "ble"))
    {
        Some("Security key")
    } else if transports
        .iter()
        .all(|transport| transport.as_ref() == "hybrid")
    {
        Some("Mobile passkey")
    } else {
        None
    }
}

fn device_name(headers: &HeaderMap) -> String {
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let platform_hint = headers
        .get("sec-ch-ua-platform")
        .and_then(|value| value.to_str().ok());
    // Mobile platforms must take precedence over the desktop tokens in their user agents.
    let platform = match platform_hint {
        Some("\"macOS\"") => Some("macOS"),
        Some("\"Windows\"") => Some("Windows"),
        Some("\"Linux\"") => Some("Linux"),
        Some("\"iPhone\"") => Some("iPhone"),
        Some("\"iPad\"") => Some("iPad"),
        Some("\"Android\"") => Some("Android"),
        _ if ua.contains("iPad") => Some("iPad"),
        _ if ua.contains("iPhone") => Some("iPhone"),
        _ if ua.contains("Android") => Some("Android"),
        _ if ua.contains("Macintosh") || ua.contains("Mac OS X") => Some("macOS"),
        _ if ua.contains("Windows") => Some("Windows"),
        _ if ua.contains("Linux") && !ua.contains("CrOS") => Some("Linux"),
        _ => None,
    };
    let browser = [
        ("Edge", &["Edg/", "EdgiOS/", "EdgA/", "Edge/"][..]),
        ("Firefox", &["Firefox/", "FxiOS/"]),
        ("Chrome", &["Chrome/", "CriOS/"]),
        ("Safari", &["Safari/"]),
    ]
    .into_iter()
    .find(|(_, tokens)| tokens.iter().any(|token| ua.contains(token)))
    .map(|(browser, _)| browser);
    match (browser, platform) {
        (Some(browser), Some(platform)) => format!("{browser} ({platform})"),
        (Some(label), None) | (None, Some(label)) => format!("{label} passkey"),
        (None, None) => "Passkey".into(),
    }
}

fn default_name(credential: &RegisterPublicKeyCredential, headers: &HeaderMap) -> String {
    // Use this only after successful WebAuthn registration. Authenticator and
    // browser metadata are display hints and do not establish device identity.
    attestation_aaguid(&credential.response.attestation_object)
        .and_then(authenticator_name)
        .or_else(|| {
            credential
                .response
                .transports
                .as_deref()
                .and_then(transport_name)
        })
        .map_or_else(|| device_name(headers), str::to_owned)
}

fn available_name(base: &str, existing: &[String]) -> String {
    let mut candidate = base.to_owned();
    let mut number = 2;
    while existing.contains(&candidate) {
        let suffix = format!(" {number}");
        let prefix: String = base.chars().take(MAX_NAME_LENGTH - suffix.len()).collect();
        candidate = prefix + &suffix;
        number += 1;
    }
    candidate
}

async fn register_finish(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<Registration>,
) -> Result<StatusCode> {
    let scope = Scope::from(scope);
    let mut tx = scope.lock(&app).await?;
    let (user, _) = input.context.actor(&scope, &mut tx, &headers, true).await?;
    let pending = take(&mut tx, &scope, &app, &headers, &input.id, true).await?;
    if pending.user_id != Some(user) {
        return refuse(tx, invalid()).await;
    }
    let label = match registration_name(input.name.as_deref()) {
        Ok(label) => label,
        Err(error) => return refuse(tx, error).await,
    };
    // Scope::lock serializes registration and renaming within this scope.
    let rp = scope.rp(&app)?;
    let existing: Vec<String> =
        sqlx::query_scalar("SELECT name FROM passkeys WHERE scope=$1 AND rp=$2 AND user_id=$3")
            .bind(scope.id())
            .bind(rp)
            .bind(user)
            .fetch_all(&mut *tx)
            .await?;
    if existing.len() >= MAX_KEYS {
        return refuse(tx, Error::bad("passkey_limit")).await;
    }
    let state: PasskeyRegistration = serde_json::from_value(pending.state).map_err(json_error)?;
    let key = match scope
        .webauthn(&app)?
        .finish_passkey_registration(&input.credential, &state)
    {
        Ok(key) => key,
        Err(_) => return refuse(tx, invalid()).await,
    };
    let label = label.map_or_else(
        || available_name(&default_name(&input.credential, &headers), &existing),
        str::to_owned,
    );
    let id = Uuid::new_v4();
    let inserted = sqlx::query(
        "INSERT INTO passkeys (id,project_id,user_id,rp,credential_id,credential,name)
                 VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (scope,rp,credential_id) DO NOTHING",
    )
    .bind(id)
    .bind(scope.project())
    .bind(user)
    .bind(rp)
    .bind(key.cred_id().as_slice())
    .bind(Stored(&key))
    .bind(label)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return refuse(tx, invalid()).await;
    }
    audit(
        &mut tx,
        scope.project(),
        scope.audit_actor(user),
        "passkey.registered",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct StartAssertion {
    email: Option<String>,
    account_id: Option<Uuid>,
    current_session_id: Option<Uuid>,
    #[serde(default)]
    reauthenticate: bool,
}

fn decoy(app: &App, rp: &str, email: &str, index: usize) -> Vec<u8> {
    let mut mac = Hmac::<sha2::Sha256>::new_from_slice(&app.0.passkey_decoy_key[..])
        .expect("HMAC accepts a 32-byte key");
    mac.update(b"signstead passkey allow list\0");
    mac.update(rp.as_bytes());
    mac.update(b"\0");
    mac.update(email.as_bytes());
    mac.update(&[index as u8]);
    mac.finalize().into_bytes().to_vec()
}

async fn assert_start(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<StartAssertion>,
) -> Result<Json<Value>> {
    let scope = Scope::from(scope);
    let rp = scope.rp(&app)?;
    let browser_id = browser(&headers)?;
    app.limit(
        scope.project(),
        "passkey.browser",
        &URL_SAFE_NO_PAD.encode(&browser_id),
    )?;
    let mut tx = scope.read_project(&app).await?;
    let (purpose, user, email) = if input.reauthenticate {
        let (user, email) = scope.actor(&mut tx, &headers, false).await?;
        if let Some(expected) = input.account_id {
            check_account(user, expected)?;
        }
        if let Some(expected) = input.current_session_id {
            check_session(&scope, &mut tx, &headers, user, expected).await?;
        }
        (REAUTH, Some(user), email)
    } else if let Some(email) = input.email {
        let email = security::email(&email)?;
        app.limit(scope.project(), "passkey.email", &email)?;
        let user = scope.by_email(&mut tx, &email).await?;
        (EMAIL, user, email)
    } else {
        (DISCOVER, None, String::new())
    };
    let (options, state) = scope
        .webauthn(&app)?
        .start_discoverable_authentication()
        .map_err(|_| Error::internal())?;
    let mut options = serde_json::to_value(options).map_err(json_error)?;
    if purpose != DISCOVER {
        let mut ids = match user {
            Some(user) => keys(&mut tx, scope.id(), rp, user).await?,
            None => Vec::new(),
        };
        if purpose == EMAIL {
            // Use stable padding for known and unknown addresses alike.
            ids.extend((ids.len()..MAX_KEYS).map(|index| decoy(&app, rp, &email, index)));
        } else if ids.is_empty() {
            return Err(Error::bad("passkey_missing"));
        }
        ids.sort();
        options["publicKey"]["allowCredentials"] = json!(
            ids.iter()
                .map(|id| json!({"type":"public-key","id":URL_SAFE_NO_PAD.encode(id)}))
                .collect::<Vec<_>>()
        );
    }
    let response = store(
        &mut tx,
        &scope,
        &app,
        &headers,
        Ceremony {
            user,
            purpose,
            state: serde_json::to_value(state).map_err(json_error)?,
        },
        options["publicKey"].take(),
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

#[derive(Deserialize)]
struct Assertion {
    account_id: Option<Uuid>,
    current_session_id: Option<Uuid>,
    website_transaction: Option<String>,
    id: String,
    credential: PublicKeyCredential,
}

async fn asserted_user(
    tx: &mut Tx<'_>,
    scope: &Scope,
    app: &App,
    headers: &HeaderMap,
    pending: Pending,
    credential: &PublicKeyCredential,
) -> Result<(Uuid, Uuid, Passkey)> {
    let webauthn = scope.webauthn(app)?;
    let user = if pending.purpose == DISCOVER {
        webauthn
            .identify_discoverable_authentication(credential)
            .map_err(|_| invalid())?
            .0
    } else {
        let owner = pending.user_id.ok_or_else(invalid)?;
        if credential
            .get_user_unique_id()
            .is_some_and(|handle| handle != owner.as_bytes())
        {
            return Err(invalid());
        }
        if pending.purpose == REAUTH && scope.actor(tx, headers, false).await?.0 != owner {
            return Err(invalid());
        }
        owner
    };
    let allowed: bool = match scope.project() {
        None => {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM console_users WHERE id=$1
            AND disabled_at IS NULL AND passkeys_valid_after<=$2::text::timestamptz)",
            )
            .bind(user)
            .bind(&pending.started)
            .fetch_one(&mut **tx)
            .await?
        }
        Some(project) => {
            sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM project_users WHERE id=$1
            AND project_id=$3 AND disabled_at IS NULL AND passkeys_valid_after<=$2::text::timestamptz)",
            )
            .bind(user)
            .bind(&pending.started)
            .bind(project)
            .fetch_one(&mut **tx)
            .await?
        }
    };
    if !allowed {
        return Err(invalid());
    }
    let (key_id, Stored(mut key)): (Uuid, Stored<Passkey>) = sqlx::query_as(
        "SELECT id,credential FROM passkeys WHERE scope=$1 AND rp=$2 AND user_id=$3 AND credential_id=$4 FOR UPDATE")
        .bind(scope.id()).bind(scope.rp(app)?).bind(user).bind(credential.get_credential_id())
        .fetch_optional(&mut **tx).await?.ok_or_else(invalid)?;
    let state: DiscoverableAuthentication =
        serde_json::from_value(pending.state).map_err(json_error)?;
    let result = webauthn
        .finish_discoverable_authentication_v2(credential, state, &key)
        .map_err(|_| invalid())?;
    if !result.user_verified() || key.update_credential(&result).is_none() {
        return Err(invalid());
    }
    Ok((user, key_id, key))
}

async fn assert_finish(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<Assertion>,
) -> Result<Response> {
    let scope = Scope::from(scope);
    let mut tx = scope.lock(&app).await?;
    if let Some(expected) = input.current_session_id {
        let (user, _) = scope.actor(&mut tx, &headers, false).await?;
        if let Some(account) = input.account_id {
            check_account(user, account)?;
        }
        check_session(&scope, &mut tx, &headers, user, expected).await?;
    }
    let pending = take(&mut tx, &scope, &app, &headers, &input.id, false).await?;
    let reauthenticate = pending.purpose == REAUTH;
    let (user, key_id, key) =
        match asserted_user(&mut tx, &scope, &app, &headers, pending, &input.credential).await {
            Ok(result) => result,
            Err(error) => return refuse(tx, error).await,
        };
    sqlx::query("UPDATE passkeys SET credential=$2 WHERE id=$1")
        .bind(key_id)
        .bind(Stored(&key))
        .execute(&mut *tx)
        .await?;
    if reauthenticate {
        scope.confirm(&mut tx, &headers).await?;
    }
    audit(
        &mut tx,
        scope.project(),
        scope.audit_actor(user),
        if reauthenticate {
            "passkey.reauthenticated"
        } else {
            "passkey.login"
        },
        &key_id.to_string(),
    )
    .await?;
    if reauthenticate {
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }
    match scope.project() {
        Some(project) => {
            project::issue_login(
                tx,
                &headers,
                project,
                user,
                input.website_transaction.as_deref(),
            )
            .await
        }
        None => console::issue_session(tx, &headers, user).await,
    }
}

#[derive(Deserialize)]
struct Change {
    id: Uuid,
    #[serde(flatten)]
    context: SessionContext,
    name: Option<String>,
}

async fn change(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<Change>,
) -> Result<StatusCode> {
    let scope = Scope::from(scope);
    let mut tx = scope.lock(&app).await?;
    let (user, _) = input.context.actor(&scope, &mut tx, &headers, true).await?;
    let rp = scope.rp(&app)?;
    let (updated, event) = if let Some(label) = input.name {
        (
            sqlx::query(
                "UPDATE passkeys SET name=$5 WHERE id=$1 AND scope=$2 AND rp=$3 AND user_id=$4",
            )
            .bind(input.id)
            .bind(scope.id())
            .bind(rp)
            .bind(user)
            .bind(name(&label)?)
            .execute(&mut *tx)
            .await?,
            "passkey.renamed",
        )
    } else {
        (
            sqlx::query("DELETE FROM passkeys WHERE id=$1 AND scope=$2 AND rp=$3 AND user_id=$4")
                .bind(input.id)
                .bind(scope.id())
                .bind(rp)
                .bind(user)
                .execute(&mut *tx)
                .await?,
            "passkey.deleted",
        )
    };
    if updated.rows_affected() != 1 {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        scope.project(),
        scope.audit_actor(user),
        event,
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct PasswordInput {
    password: String,
    account_id: Option<Uuid>,
    current_session_id: Option<Uuid>,
}

async fn reauthenticate(
    State(app): State<App>,
    extension: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<PasswordInput>,
) -> Result<StatusCode> {
    let scope = Scope::from(extension);
    let proof = scope
        .session_digest(&headers)
        .ok_or_else(Error::unauthorized)?;
    let (sessions, users, valid, rate, event) = match &scope {
        Scope::Console => (
            "console_sessions",
            "console_users",
            Cow::Owned(format!("$2::uuid IS NULL AND {}", console::SESSION_VALID)),
            "console.reauthenticate",
            "console.reauthenticated",
        ),
        Scope::Project(_) => (
            "project_sessions",
            "project_users",
            Cow::Borrowed(project::SESSION_VALID),
            "project.reauthenticate",
            "member.reauthenticated",
        ),
    };
    let mut tx = scope.password_transaction(&app, false).await?;
    let (user, session, email, hash): (Uuid, Uuid, String, String) = sqlx::query_as(&format!(
        "SELECT u.id,s.id,u.email,u.password_hash FROM {sessions} s,{users} u WHERE {valid}"
    ))
    .bind(&proof)
    .bind(scope.project())
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::unauthorized)?;
    if let Some(expected) = input.account_id {
        check_account(user, expected)?;
    }
    if input
        .current_session_id
        .is_some_and(|expected| session != expected)
    {
        return Err(Error::conflict("security_session_changed"));
    }
    app.limit(scope.project(), rate, &email)?;
    tx.rollback().await?;

    if !password(&app, input.password, Some(hash.clone())).await? {
        return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    let mut tx = scope.password_transaction(&app, true).await?;
    let updated = sqlx::query(&format!(
        "UPDATE {sessions} AS s SET last_seen=clock_timestamp(),authenticated_at=clock_timestamp()
         FROM {users} u WHERE {valid} AND s.id=$3 AND u.id=$4 AND u.password_hash=$5"
    ))
    .bind(proof)
    .bind(scope.project())
    .bind(session)
    .bind(user)
    .bind(hash)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated != 1 {
        return Err(Error::conflict("security_session_changed"));
    }
    audit(
        &mut tx,
        scope.project(),
        scope.audit_actor(user),
        event,
        &user.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// Watermark also invalidates ownerless discoverable challenges created before
// recovery or disabling. No credential identifier is required for that check.
pub(crate) async fn invalidate(
    tx: &mut Tx<'_>,
    project: Option<Uuid>,
    user: Uuid,
    revoke: bool,
) -> Result<()> {
    let scope = project.unwrap_or_else(Uuid::nil);
    match project {
        None => sqlx::query("UPDATE console_users SET passkeys_valid_after=clock_timestamp() WHERE id=$1")
            .bind(user).execute(&mut **tx).await?,
        Some(project) => sqlx::query("UPDATE project_users SET passkeys_valid_after=clock_timestamp() WHERE id=$1 AND project_id=$2")
            .bind(user).bind(project).execute(&mut **tx).await?,
    };
    sqlx::query("DELETE FROM passkey_ceremonies WHERE scope=$1 AND user_id=$2")
        .bind(scope)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    if revoke {
        sqlx::query("DELETE FROM passkeys WHERE scope=$1 AND user_id=$2")
            .bind(scope)
            .bind(user)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_cbor_2::Value as Cbor;

    #[test]
    fn extracts_aaguid_from_attested_credential_data() {
        let object = |data: Vec<u8>| {
            serde_cbor_2::to_vec(&Cbor::Map(
                [(Cbor::Text("authData".into()), Cbor::Bytes(data))].into(),
            ))
            .unwrap()
        };
        let id = uuid::uuid!("fbfc3007-154e-4ecc-8c0b-6e020557d7bd");
        let mut data = vec![0; 37];
        data.extend_from_slice(id.as_bytes());
        assert_eq!(attestation_aaguid(&object(data.clone())), None);
        data[32] = 0x40;
        assert_eq!(attestation_aaguid(&object(data.clone())), Some(id));
        data.pop();
        assert_eq!(attestation_aaguid(&object(data)), None);
        assert_eq!(attestation_aaguid(b"not CBOR"), None);
        assert_eq!(authenticator_name(id), Some("Apple Passwords"));
        assert_eq!(
            authenticator_name(uuid::uuid!("dd4ec289-e01d-41c9-bb89-70fa845d4bf2")),
            Some("iCloud Keychain (Managed)")
        );
        assert_eq!(
            authenticator_name(uuid::uuid!("50726f74-6f6e-5061-7373-50726f746f6e")),
            Some("Proton Pass")
        );
        assert_eq!(authenticator_name(Uuid::nil()), None);
        assert_eq!(authenticator_name(Uuid::from_u128(u128::MAX)), None);
    }

    #[test]
    fn transport_labels_require_exclusive_transport_types() {
        for transports in [&["usb"][..], &["nfc", "ble"], &["usb", "nfc", "ble"]] {
            assert_eq!(transport_name(transports), Some("Security key"));
        }
        assert_eq!(transport_name(&["hybrid"]), Some("Mobile passkey"));
        for transports in [
            &[] as &[&str],
            &["internal"],
            &["usb", "internal"],
            &["usb", "hybrid"],
            &["hybrid", "internal"],
            &["usb", "unknown"],
        ] {
            assert_eq!(transport_name(transports), None, "{transports:?}");
        }
    }

    #[test]
    fn device_labels_only_use_recognized_platforms_and_browsers() {
        for (hint, ua, expected) in [
            (
                "",
                "Mozilla/5.0 (iPhone; like Mac OS X) Safari/605.1",
                "Safari (iPhone)",
            ),
            (
                "",
                "Mozilla/5.0 (iPad; like Mac OS X) CriOS/131 Safari/604.1",
                "Chrome (iPad)",
            ),
            (
                "",
                "Mozilla/5.0 (Linux; Android 10) Firefox/130",
                "Firefox (Android)",
            ),
            (
                "",
                "Mozilla/5.0 (Windows NT 10.0) Chrome/131 Safari/537.36 Edg/131",
                "Edge (Windows)",
            ),
            (
                "",
                "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/131 Safari/537.36",
                "Chrome (Linux)",
            ),
            (
                "\"macOS\"",
                "Mozilla/5.0 (X11; Linux x86_64) Chrome/131",
                "Chrome (macOS)",
            ),
            ("\"Linux\"", "Unrecognized browser", "Linux passkey"),
            (
                "\"unknown device\"",
                "Mozilla/5.0 (Macintosh; Intel Mac OS X)",
                "macOS passkey",
            ),
            ("", "Firefox/130", "Firefox passkey"),
            (
                "\"personal laptop\"",
                "Unrecognized browser <script>",
                "Passkey",
            ),
            ("", "", "Passkey"),
        ] {
            let mut headers = HeaderMap::new();
            if !hint.is_empty() {
                headers.insert("sec-ch-ua-platform", hint.parse().unwrap());
            }
            if !ua.is_empty() {
                headers.insert(header::USER_AGENT, ua.parse().unwrap());
            }
            assert_eq!(device_name(&headers), expected, "{hint:?} {ua:?}");
        }
    }

    #[test]
    fn registration_names_trim_and_keep_renaming_validation() {
        assert_eq!(registration_name(None).unwrap(), None);
        assert_eq!(registration_name(Some("   ")).unwrap(), None);
        assert_eq!(
            registration_name(Some(" Work laptop ")).unwrap(),
            Some("Work laptop")
        );
        let max = "钥".repeat(MAX_NAME_LENGTH);
        assert_eq!(registration_name(Some(&max)).unwrap(), Some(max.as_str()));
        for invalid in [
            "\t",
            "Work\n",
            "Work\tkey",
            &format!("{max}匙"),
            &" ".repeat(101),
            &format!("{} ", "x".repeat(100)),
        ] {
            assert!(matches!(
                registration_name(Some(invalid)),
                Err(Error(StatusCode::BAD_REQUEST, "invalid_name"))
            ));
            assert!(matches!(
                name(invalid),
                Err(Error(StatusCode::BAD_REQUEST, "invalid_name"))
            ));
        }
        assert!(matches!(
            name("   "),
            Err(Error(StatusCode::BAD_REQUEST, "invalid_name"))
        ));
    }

    #[test]
    fn generated_names_skip_collisions_and_reserve_space_for_suffix() {
        assert_eq!(available_name("Passkey", &[]), "Passkey");
        assert_eq!(available_name("Passkey", &["Passkey".into()]), "Passkey 2");
        assert_eq!(
            available_name(
                "Passkey",
                &["Passkey 2".into(), "Passkey".into(), "Passkey 4".into()]
            ),
            "Passkey 3"
        );
        let max = "钥".repeat(MAX_NAME_LENGTH);
        assert_eq!(
            available_name(&max, std::slice::from_ref(&max)),
            format!("{} 2", "钥".repeat(MAX_NAME_LENGTH - 2))
        );
    }
}
