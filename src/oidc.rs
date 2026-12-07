use crate::*;
use axum::{
    Extension, Form,
    extract::{Query, RawQuery},
    response::Redirect,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use security::{digest, encode, token};
use sqlx::types::Json as SqlJson;
use url::Url;

const BROWSER_COOKIE: &str = "__Host-signstead-authorization";
pub(crate) const CREDENTIAL_RESPONSE_HEADERS: [(header::HeaderName, &str); 2] = [
    (header::CACHE_CONTROL, "no-store"),
    (header::PRAGMA, "no-cache"),
];

pub fn router() -> Router<App> {
    Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_metadata),
        )
        .route("/oauth/jwks", get(jwks))
        .route("/oauth/authorize", get(authorize))
        .route("/oauth/continue", get(continue_authorization))
        .route("/api/project/authorization", get(authorization_context))
        .route(
            "/api/project/authorization/cancel",
            post(cancel_authorization),
        )
        .route(
            "/api/project/authorization/decision",
            post(decide_authorization),
        )
        .route("/oauth/token", post(exchange))
        .route("/oauth/userinfo", get(userinfo).post(userinfo))
}

fn metadata(body: Value) -> Response {
    ([(header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], Json(body)).into_response()
}

async fn discovery(
    State(app): State<App>,
    Extension(project): Extension<Project>,
) -> Result<Response> {
    let tx = project::active(&app, &project).await?;
    tx.commit().await?;
    let iss = project.origin()?;
    Ok(metadata(json!({
        "issuer":iss,
        "authorization_endpoint":format!("{iss}/oauth/authorize"),
        "token_endpoint":format!("{iss}/oauth/token"),
        "userinfo_endpoint":format!("{iss}/oauth/userinfo"),
        "jwks_uri":format!("{iss}/oauth/jwks"),
        "response_types_supported":["code"],
        "response_modes_supported":["query"],
        "grant_types_supported":["authorization_code"],
        "token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],
        "subject_types_supported":["public"],
        "id_token_signing_alg_values_supported":["RS256"],
        "scopes_supported":["openid","profile","email"],
        "claims_supported":["iss","aud","sub","iat","exp","nonce","name","preferred_username","email","email_verified"],
        "code_challenge_methods_supported":["S256"],
        "request_uri_parameter_supported":false,
        "authorization_response_iss_parameter_supported":true
    })))
}

async fn oauth_metadata(
    State(app): State<App>,
    Extension(project): Extension<Project>,
) -> Result<Response> {
    let mut tx = project::active(&app, &project).await?;
    let (offline, dcr): (bool, bool) = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM client_resource_access a
            JOIN oauth_clients c ON (c.project_id,c.id)=(a.project_id,a.client_id)
            JOIN api_resources r ON (r.project_id,r.id)=(a.project_id,a.resource_id)
            WHERE a.project_id=$1 AND a.allow_offline AND c.enabled AND r.enabled)
         OR EXISTS (SELECT FROM api_resources WHERE project_id=$1 AND enabled AND allow_dynamic_registration AND allow_dynamic_offline),
         EXISTS (SELECT FROM api_resources WHERE project_id=$1 AND enabled AND allow_dynamic_registration)",
    )
    .bind(project.id)
    .fetch_one(&mut *tx)
    .await?;
    let operation_scopes: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT s.scope COLLATE \"C\" FROM mcp_scopes s
         JOIN api_resources r ON (r.project_id,r.id)=(s.project_id,s.resource_id)
         WHERE s.project_id=$1 AND r.enabled
           AND s.scope NOT IN ('openid','profile','email','offline_access') ORDER BY 1",
    )
    .bind(project.id)
    .fetch_all(&mut *tx)
    .await?;
    let mut scopes: Vec<String> = vec!["openid".into(), "profile".into(), "email".into()];
    scopes.extend(operation_scopes);
    let mut grants = vec!["authorization_code"];
    if offline {
        grants.push("refresh_token");
        scopes.push("offline_access".into());
    }
    tx.commit().await?;
    let iss = project.origin()?;
    let mut body = json!({"issuer":iss,"authorization_endpoint":format!("{iss}/oauth/authorize"),
        "token_endpoint":format!("{iss}/oauth/token"),"introspection_endpoint":format!("{iss}/oauth/introspect"),
        "revocation_endpoint":format!("{iss}/oauth/revoke"),"revocation_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],
        "jwks_uri":format!("{iss}/oauth/jwks"),"response_types_supported":["code"],"response_modes_supported":["query"],
        "grant_types_supported":grants,"token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post","none"],
        "introspection_endpoint_auth_methods_supported":["client_secret_basic"],"code_challenge_methods_supported":["S256"],
        "request_uri_parameter_supported":false,"authorization_response_iss_parameter_supported":true});
    if dcr {
        body["registration_endpoint"] = json!(format!("{iss}/oauth/register"));
    }
    body["scopes_supported"] = json!(scopes);
    Ok(metadata(body))
}

async fn jwks(State(app): State<App>, Extension(project): Extension<Project>) -> Result<Response> {
    let mut tx = project::active(&app, &project).await?;
    let keys: Vec<Value> = sqlx::query_scalar(&format!(
        "SELECT jwk FROM (
            SELECT jwk,0 AS source,published_at AS since,kid FROM signing_keys
            WHERE project_id=$1 AND state IN ('next','active','retiring')
            UNION ALL
            SELECT t.public_jwk,1,t.created_at,t.kid {} WHERE t.project_id=$1
                AND t.kid IS NOT NULL AND t.public_jwk IS NOT NULL AND {}
         ) keys ORDER BY source,since,kid",
        mcp::personal_tokens::LIVE_JOINS,
        mcp::personal_tokens::live_predicate()
    ))
    .bind(project.id)
    .fetch_all(&mut *tx)
    .await?;
    let seconds: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    let date = std::time::UNIX_EPOCH
        + Duration::from_secs(seconds.try_into().map_err(|_| Error::internal())?);
    Ok((
        [
            (
                header::CACHE_CONTROL,
                format!(
                    "public, max-age={}, must-revalidate",
                    signing_keys::JWKS_MAX_AGE
                ),
            ),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".to_owned()),
            (header::DATE, httpdate::fmt_http_date(date)),
        ],
        Json(json!({"keys":keys})),
    )
        .into_response())
}

#[derive(Deserialize, Serialize)]
struct Authorization {
    client_id: Uuid,
    redirect_uri: String,
    response_type: Option<String>,
    scope: Option<String>,
    code_challenge_method: Option<String>,
    code_challenge: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    prompt: Option<String>,
    ui_locales: Option<String>,
    response_mode: Option<String>,
    resource: Option<String>,
    request: Option<String>,
    request_uri: Option<String>,
    max_age: Option<String>,
    claims: Option<String>,
    id_token_hint: Option<String>,
}

impl Authorization {
    fn validation_error(&self, allow_no_pkce: bool) -> Option<&'static str> {
        if self.response_type.as_deref() != Some("code") {
            return Some("unsupported_response_type");
        }
        if self.scope.as_deref().is_none_or(|scope| {
            !scope.split(' ').any(|s| s == "openid")
                || scope
                    .split(' ')
                    .any(|s| !matches!(s, "openid" | "profile" | "email"))
        }) {
            return Some("invalid_scope");
        }
        let valid_pkce = match (
            self.code_challenge.as_deref(),
            self.code_challenge_method.as_deref(),
        ) {
            (Some(challenge), Some("S256")) => challenge.len() == 43 && pkce(challenge),
            (None, None) => allow_no_pkce,
            _ => false,
        };
        if !valid_pkce
            || self.state.as_ref().is_some_and(|s| s.len() > 1024)
            || self
                .nonce
                .as_ref()
                .is_some_and(|s| s.is_empty() || s.len() > 512)
            || !matches!(
                self.prompt.as_deref(),
                None | Some("none" | "login" | "consent" | "login consent" | "consent login")
            )
            || self
                .response_mode
                .as_deref()
                .is_some_and(|mode| mode != "query")
            || self.resource.is_some()
            || self.request.is_some()
            || self.request_uri.is_some()
            || self.max_age.is_some()
            || self.claims.is_some()
            || self.id_token_hint.is_some()
        {
            return Some("invalid_request");
        }
        None
    }
    fn prompts(&self, prompt: &str) -> bool {
        self.prompt
            .as_deref()
            .is_some_and(|value| value.split(' ').any(|item| item == prompt))
    }

    fn scopes(&self) -> Vec<&str> {
        let mut seen = HashSet::new();
        self.scope
            .as_deref()
            .unwrap_or_default()
            .split_ascii_whitespace()
            .filter(|scope| seen.insert(*scope))
            .collect()
    }

    fn redirect(&self, project: &Project, key: &str, value: &str) -> Result<Response> {
        authorization_redirect(
            &self.redirect_uri,
            self.state.as_deref(),
            project,
            key,
            value,
        )
    }
}

pub(crate) fn authorization_redirect(
    redirect_uri: &str,
    state: Option<&str>,
    project: &Project,
    key: &str,
    value: &str,
) -> Result<Response> {
    let parsed = Url::parse(redirect_uri).map_err(|_| Error::internal())?;
    let target = if redirect_uri.is_ascii() {
        redirect_uri
    } else {
        parsed.as_str()
    };
    let mut response = url::form_urlencoded::Serializer::new(String::new());
    response
        .append_pair(key, value)
        .append_pair("iss", project.origin()?);
    if let Some(state) = state.filter(|state| state.len() <= 1024) {
        response.append_pair("state", state);
    }
    let separator = match target.split_once('?') {
        Some((_, "")) => "",
        Some(_) => "&",
        None => "?",
    };
    Ok(Redirect::to(&format!("{target}{separator}{}", response.finish())).into_response())
}

pub(crate) fn pkce(value: &str) -> bool {
    value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
}

#[derive(sqlx::FromRow)]
struct AuthorizationClient {
    oidc_enabled: bool,
    name: String,
    enabled: bool,
    allow_no_pkce: bool,
    consent_mode: String,
    client_type: String,
}

async fn registered_client(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    uri: &str,
) -> Result<Option<AuthorizationClient>> {
    let configured: Option<AuthorizationClient> = sqlx::query_as(
        "SELECT name,enabled,allow_no_pkce,consent_mode,client_type,oidc_enabled
         FROM oauth_clients WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(client)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some(website) = configured {
        if redirect_uris::matches(
            tx,
            project,
            client,
            website.client_type == "native_public",
            uri,
        )
        .await?
        {
            return Ok(Some(website));
        }
    }
    Ok(None)
}

async fn website(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    uri: &str,
) -> Result<Option<AuthorizationClient>> {
    Ok(registered_client(tx, project, client, uri)
        .await?
        .filter(|client| client.oidc_enabled))
}

async fn needs_consent(
    tx: &mut Tx<'_>,
    project: Uuid,
    request: &Authorization,
    website: &AuthorizationClient,
    user: Uuid,
) -> Result<bool> {
    if request.prompts("consent") {
        return Ok(true);
    }
    if website.consent_mode == "implicit" {
        return Ok(false);
    }
    let approved: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM website_consents
         WHERE project_id=$1 AND client_id=$2 AND user_id=$3 AND scopes @> $4::text[])",
    )
    .bind(project)
    .bind(request.client_id)
    .bind(user)
    .bind(request.scopes())
    .fetch_one(&mut **tx)
    .await?;
    Ok(!approved)
}

async fn authorize(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response> {
    let params: Vec<_> =
        url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes()).collect();
    let unique = |name: &str| {
        let mut values = params
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.as_ref());
        let first = values.next()?;
        values.next().is_none().then_some(first)
    };
    let invalid_route = || local_problem(&headers, "invalid_client_or_redirect", "invalid-request");
    let (Some(client), Some(redirect_uri)) = (
        unique("client_id").and_then(|value| value.parse::<Uuid>().ok()),
        unique("redirect_uri"),
    ) else {
        return Ok(invalid_route());
    };
    let mut tx = project::active(&app, &project).await?;
    let Some(website) = registered_client(&mut tx, project.id, client, redirect_uri).await? else {
        return Ok(invalid_route());
    };
    let mut names = HashSet::new();
    if params.iter().any(|(key, _)| !names.insert(key.as_ref())) {
        return authorization_redirect(
            redirect_uri,
            unique("state"),
            &project,
            "error",
            "invalid_request",
        );
    }
    let fields: serde_json::Map<String, Value> = params
        .iter()
        .map(|(key, value)| (key.to_string(), json!(value)))
        .collect();
    if fields.contains_key("resource") || !website.oidc_enabled {
        return mcp::authorize(
            &app,
            &project,
            tx,
            client,
            website.enabled,
            redirect_uri,
            fields,
            query.as_deref(),
        )
        .await;
    }
    let Ok(input) = serde_json::from_value::<Authorization>(Value::Object(fields)) else {
        return authorization_redirect(
            redirect_uri,
            unique("state"),
            &project,
            "error",
            "invalid_request",
        );
    };
    if !website.enabled {
        return input.redirect(&project, "error", "unauthorized_client");
    }
    if let Some(error) = input.validation_error(website.allow_no_pkce) {
        return input.redirect(&project, "error", error);
    }
    let active_session = project::session(&mut tx, &headers, project.id).await?;
    if !input.prompts("login")
        && let Some((user, ref session)) = active_session
    {
        if website_access::assigned(&mut tx, project.id, input.client_id, user).await? {
            if !needs_consent(&mut tx, project.id, &input, &website, user).await? {
                return issue_code(tx, &project, input, user, session.clone()).await;
            }
            if input.prompts("none") {
                return input.redirect(&project, "error", "consent_required");
            }
        } else if input.prompts("none") {
            return input.redirect(&project, "error", "access_denied");
        }
    }
    if input.prompts("none") {
        return input.redirect(&project, "error", "login_required");
    }
    if app
        .limit(
            Some(project.id),
            "oidc.authorize",
            &input.client_id.to_string(),
        )
        .is_err()
    {
        return input.redirect(&project, "error", "temporarily_unavailable");
    }
    let browser = token();
    let transaction = token();
    sqlx::query("INSERT INTO authorizations (project_id,digest,client_id,browser_digest,request,member_id) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(project.id).bind(digest(&transaction)).bind(input.client_id).bind(digest(&browser)).bind(SqlJson(&input)).bind(active_session.map(|(user,_)|user))
        .execute(&mut *tx).await?;
    tx.commit().await?;
    Ok((
        [(
            header::SET_COOKIE,
            security::set_cookie(&transaction_cookie(&transaction), &browser, 300),
        )],
        Redirect::to(&login_location(&transaction, &input)),
    )
        .into_response())
}

fn transaction_cookie(transaction: &str) -> String {
    format!("{BROWSER_COOKIE}-{transaction}")
}

pub(crate) fn locale_query(raw: Option<&str>) -> String {
    let Some(raw) = raw.filter(|input| input.len() <= 256) else {
        return String::new();
    };
    let locales = raw
        .split(' ')
        .filter(|tag| language_tag(tag))
        .collect::<Vec<_>>();
    if locales.is_empty() {
        return String::new();
    }
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query.append_pair("ui_locales", &locales.join(" "));
    format!("&{}", query.finish())
}

// RFC 5646 syntax, independent of which languages the frontend currently serves.
fn language_tag(tag: &str) -> bool {
    let tag = tag.to_ascii_lowercase();
    if matches!(
        tag.as_str(),
        "art-lojban"
            | "cel-gaulish"
            | "en-gb-oed"
            | "i-ami"
            | "i-bnn"
            | "i-default"
            | "i-enochian"
            | "i-hak"
            | "i-klingon"
            | "i-lux"
            | "i-mingo"
            | "i-navajo"
            | "i-pwn"
            | "i-tao"
            | "i-tay"
            | "i-tsu"
            | "no-bok"
            | "no-nyn"
            | "sgn-be-fr"
            | "sgn-be-nl"
            | "sgn-ch-de"
            | "zh-guoyu"
            | "zh-hakka"
            | "zh-min"
            | "zh-min-nan"
            | "zh-xiang"
    ) {
        return true;
    }
    let alpha = |part: &str| part.bytes().all(|b| b.is_ascii_alphabetic());
    let numeric = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    let mut parts = tag.split('-').peekable();
    if parts.clone().any(|part| {
        !(1..=8).contains(&part.len()) || !part.bytes().all(|b| b.is_ascii_alphanumeric())
    }) {
        return false;
    }
    let language = parts.next().unwrap_or_default();
    if language == "x" {
        return parts.next().is_some();
    }
    if !(2..=8).contains(&language.len()) || !alpha(language) {
        return false;
    }
    if language.len() <= 3 {
        for _ in 0..3 {
            if parts
                .next_if(|part| part.len() == 3 && alpha(part))
                .is_none()
            {
                break;
            }
        }
    }
    parts.next_if(|part| part.len() == 4 && alpha(part));
    parts.next_if(|part| (part.len() == 2 && alpha(part)) || (part.len() == 3 && numeric(part)));
    let mut variants = HashSet::new();
    while let Some(variant) = parts
        .next_if(|part| part.len() >= 5 || (part.len() == 4 && part.as_bytes()[0].is_ascii_digit()))
    {
        if !variants.insert(variant) {
            return false;
        }
    }
    let mut extensions = HashSet::new();
    while let Some(singleton) = parts.next() {
        if singleton == "x" {
            return parts.next().is_some();
        }
        if singleton.len() != 1
            || !extensions.insert(singleton)
            || parts.next_if(|part| part.len() >= 2).is_none()
        {
            return false;
        }
        while parts.next_if(|part| part.len() >= 2).is_some() {}
    }
    true
}

pub(crate) async fn bind_pending_member(
    tx: &mut Tx<'_>,
    project: Uuid,
    headers: &HeaderMap,
    transaction: &str,
    user: Uuid,
) -> Result<()> {
    if let Some(browser) = security::cookie(headers, &transaction_cookie(transaction)) {
        sqlx::query("UPDATE authorizations SET member_id=$4
            WHERE project_id=$1 AND digest=$2 AND browser_digest=$3 AND expires_at>clock_timestamp()")
            .bind(project).bind(digest(transaction)).bind(digest(&browser)).bind(user)
            .execute(&mut **tx).await?;
    }
    Ok(())
}

fn login_location(transaction: &str, request: &Authorization) -> String {
    format!(
        "/login?transaction={transaction}{}",
        locale_query(request.ui_locales.as_deref())
    )
}

fn local_problem(headers: &HeaderMap, code: &'static str, page: &str) -> Response {
    let navigation = headers
        .get("sec-fetch-mode")
        .is_some_and(|v| v == "navigate")
        || headers
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("text/html"));
    if navigation {
        Redirect::to(&format!("/login?problem={page}")).into_response()
    } else {
        Error::bad(code).into_response()
    }
}

#[derive(Deserialize)]
struct Continuation {
    transaction: String,
}
async fn authorization_request(
    tx: &mut Tx<'_>,
    project: Uuid,
    headers: &HeaderMap,
    transaction: &str,
) -> Result<Authorization> {
    let invalid = || Error::bad("invalid_authorization");
    if transaction.len() != 43 || !pkce(transaction) {
        return Err(invalid());
    }
    let browser =
        security::cookie(headers, &transaction_cookie(transaction)).ok_or_else(invalid)?;
    let SqlJson(request) = sqlx::query_scalar(
        "SELECT request FROM authorizations
         WHERE project_id=$1 AND digest=$2 AND browser_digest=$3 AND expires_at>clock_timestamp()
         FOR UPDATE",
    )
    .bind(project)
    .bind(digest(transaction))
    .bind(digest(&browser))
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(invalid)?;
    Ok(request)
}

async fn consume_authorization(tx: &mut Tx<'_>, project: Uuid, transaction: &str) -> Result<()> {
    sqlx::query("DELETE FROM authorizations WHERE project_id=$1 AND digest=$2")
        .bind(project)
        .bind(digest(transaction))
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn authorized_session(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    transaction: &str,
    request: &Authorization,
) -> Result<Option<(Uuid, Vec<u8>)>> {
    let Some((user, session)) = project::session(tx, headers, project).await? else {
        return Ok(None);
    };
    if request.prompts("login") {
        let fresh: bool = sqlx::query_scalar(
            "SELECT s.authenticated_at >= a.created_at FROM project_sessions s JOIN authorizations a USING (project_id)
             WHERE s.project_id=$1 AND s.digest=$2 AND a.digest=$3",
        ).bind(project).bind(&session).bind(digest(transaction)).fetch_one(&mut **tx).await?;
        if !fresh {
            return Ok(None);
        }
    }
    Ok(Some((user, session)))
}

async fn authorization_context(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Query(input): Query<Continuation>,
) -> Result<Json<Value>> {
    let mut tx = project::active(&app, &project).await?;
    let request = authorization_request(&mut tx, project.id, &headers, &input.transaction).await?;
    let website = website(
        &mut tx,
        project.id,
        request.client_id,
        &request.redirect_uri,
    )
    .await?
    .filter(|website| website.enabled)
    .ok_or_else(|| Error::bad("invalid_authorization"))?;
    let session =
        authorized_session(&mut tx, &headers, project.id, &input.transaction, &request).await?;
    let (status, email, review) = if let Some((user, session)) = session {
        bind_pending_member(&mut tx, project.id, &headers, &input.transaction, user).await?;
        let email: String =
            sqlx::query_scalar("SELECT email FROM project_users WHERE project_id=$1 AND id=$2")
                .bind(project.id)
                .bind(user)
                .fetch_one(&mut *tx)
                .await?;
        let status =
            if website_access::assigned(&mut tx, project.id, request.client_id, user).await? {
                if needs_consent(&mut tx, project.id, &request, &website, user).await? {
                    "consent_required"
                } else {
                    "ready"
                }
            } else {
                "denied"
            };
        let review = matches!(status, "ready" | "consent_required")
            .then(|| security::authorization_review(&input.transaction, &session));
        (status, Some(email), review)
    } else {
        ("login", None, None)
    };
    tx.commit().await?;
    Ok(Json(json!({
        "status": status,
        "email": email,
        "client": website.name,
        "project": project.name,
        "application": website.name,
        "scopes": request.scopes(),
        "review": review,
        "callback": request.redirect_uri,
    })))
}

async fn cancel_authorization(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Continuation>,
) -> Result<Response> {
    let mut tx = project::active(&app, &project).await?;
    let request = authorization_request(&mut tx, project.id, &headers, &input.transaction).await?;
    if website(
        &mut tx,
        project.id,
        request.client_id,
        &request.redirect_uri,
    )
    .await?
    .is_none_or(|site| !site.enabled)
    {
        return Err(Error::bad("invalid_authorization"));
    }
    consume_authorization(&mut tx, project.id, &input.transaction).await?;
    tx.commit().await?;
    let redirect = request.redirect(&project, "error", "access_denied")?;
    let location = redirect.headers()[header::LOCATION]
        .to_str()
        .map_err(|_| Error::internal())?;
    Ok((
        [(
            header::SET_COOKIE,
            clear_transaction_cookie(&input.transaction),
        )],
        Json(json!({"location":location})),
    )
        .into_response())
}

fn clear_transaction_cookie(transaction: &str) -> String {
    security::set_cookie(&transaction_cookie(transaction), "", 0)
}

async fn continue_authorization(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    RawQuery(query): RawQuery,
) -> Result<Response> {
    let invalid = || local_problem(&headers, "invalid_authorization", "expired");
    let params: Vec<_> =
        url::form_urlencoded::parse(query.as_deref().unwrap_or_default().as_bytes()).collect();
    let (transaction, review) = match params.as_slice() {
        [(key, transaction)] if key == "transaction" => (transaction, None),
        [(key, transaction), (proof, review)] | [(proof, review), (key, transaction)]
            if key == "transaction" && proof == "review" =>
        {
            (transaction, Some(review))
        }
        _ => return Ok(invalid()),
    };
    let mut tx = project::active(&app, &project).await?;
    let request = match authorization_request(&mut tx, project.id, &headers, transaction).await {
        Ok(request) => request,
        Err(Error(StatusCode::BAD_REQUEST, _)) => return Ok(invalid()),
        Err(error) => return Err(error),
    };
    let Some(website) = website(
        &mut tx,
        project.id,
        request.client_id,
        &request.redirect_uri,
    )
    .await?
    .filter(|website| website.enabled) else {
        return Ok(invalid());
    };
    let Some((user, session)) =
        authorized_session(&mut tx, &headers, project.id, transaction, &request).await?
    else {
        return Ok(Redirect::to(&login_location(transaction, &request)).into_response());
    };
    if !review.is_some_and(|review| {
        security::equal(
            review.as_bytes(),
            security::authorization_review(transaction, &session).as_bytes(),
        )
    }) || !website_access::assigned(&mut tx, project.id, request.client_id, user).await?
        || needs_consent(&mut tx, project.id, &request, &website, user).await?
    {
        return Ok(Redirect::to(&login_location(transaction, &request)).into_response());
    }
    consume_authorization(&mut tx, project.id, transaction).await?;
    let mut response = issue_code(tx, &project, request, user, session).await?;
    response.headers_mut().append(
        header::SET_COOKIE,
        clear_transaction_cookie(transaction)
            .parse()
            .map_err(|_| Error::internal())?,
    );
    Ok(response)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Decision {
    Approve,
    Deny,
}

#[derive(Deserialize)]
struct AuthorizationDecision {
    transaction: String,
    review: String,
    decision: Decision,
}

async fn decide_authorization(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<AuthorizationDecision>,
) -> Result<Response> {
    let invalid = || Error::bad("invalid_authorization");
    let mut tx = project::changing_session(&app, &project).await?;
    let request = authorization_request(&mut tx, project.id, &headers, &input.transaction).await?;
    let website = website(
        &mut tx,
        project.id,
        request.client_id,
        &request.redirect_uri,
    )
    .await?
    .filter(|website| website.enabled)
    .ok_or_else(invalid)?;
    let (user, session) =
        authorized_session(&mut tx, &headers, project.id, &input.transaction, &request)
            .await?
            .ok_or_else(Error::unauthorized)?;
    if !security::equal(
        input.review.as_bytes(),
        security::authorization_review(&input.transaction, &session).as_bytes(),
    ) || !website_access::assigned(&mut tx, project.id, request.client_id, user).await?
        || !(website.consent_mode == "explicit" || request.prompts("consent"))
    {
        return Err(invalid());
    }
    consume_authorization(&mut tx, project.id, &input.transaction).await?;
    let action = match input.decision {
        Decision::Approve => "oidc.consent_granted",
        Decision::Deny => "oidc.consent_denied",
    };
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, user),
        action,
        &request.client_id.to_string(),
    )
    .await?;
    let redirect = match input.decision {
        Decision::Approve => {
            sqlx::query("INSERT INTO website_consents (project_id,client_id,user_id,scopes)
                VALUES ($1,$2,$3,$4) ON CONFLICT (project_id,client_id,user_id) DO UPDATE
                SET scopes=ARRAY(SELECT DISTINCT scope FROM unnest(website_consents.scopes || EXCLUDED.scopes)
                    AS scope ORDER BY scope),approved_at=clock_timestamp()")
                .bind(project.id).bind(request.client_id).bind(user).bind(request.scopes())
                .execute(&mut *tx).await?;
            issue_code(tx, &project, request, user, session).await?
        }
        Decision::Deny => {
            tx.commit().await?;
            request.redirect(&project, "error", "access_denied")?
        }
    };
    Ok(([(header::SET_COOKIE, clear_transaction_cookie(&input.transaction))],
        Json(json!({"location":redirect.headers()[header::LOCATION].to_str().map_err(|_| Error::internal())?})))
        .into_response())
}

async fn issue_code(
    mut tx: Tx<'_>,
    project: &Project,
    input: Authorization,
    user: Uuid,
    session: Vec<u8>,
) -> Result<Response> {
    let code = token();
    sqlx::query("INSERT INTO authorization_codes (project_id,digest,client_id,user_id,session_digest,request) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(project.id).bind(digest(&code)).bind(input.client_id).bind(user).bind(session).bind(SqlJson(&input))
        .execute(&mut *tx).await?;
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, user),
        "oidc.code_issued",
        &input.client_id.to_string(),
    )
    .await?;
    tx.commit().await?;
    input.redirect(project, "code", &code)
}

#[derive(Deserialize)]
pub(crate) struct Exchange {
    pub(crate) grant_type: String,
    pub(crate) code: Option<String>,
    pub(crate) redirect_uri: Option<String>,
    pub(crate) code_verifier: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    pub(crate) resource: Option<String>,
    pub(crate) refresh_token: Option<String>,
    pub(crate) scope: Option<String>,
}

pub(crate) fn client_credential(headers: &HeaderMap) -> Option<(Uuid, String)> {
    let (scheme, value) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("Basic") {
        return None;
    }
    let decoded = String::from_utf8(STANDARD.decode(value).ok()?).ok()?;
    let (id, secret) = decoded.split_once(':')?;
    // OAuth applies form encoding to each credential before HTTP Basic.
    let id = percent_encoding::percent_decode_str(id)
        .decode_utf8()
        .ok()?;
    let secret = percent_encoding::percent_decode_str(secret)
        .decode_utf8()
        .ok()?;
    if secret.len() != 43 || !pkce(&secret) {
        return None;
    }
    Some((id.parse().ok()?, secret.into_owned()))
}

pub(crate) fn invalid_client() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(header::WWW_AUTHENTICATE, "Basic realm=\"Signstead\"")],
        Json(json!({"error":"invalid_client"})),
    )
        .into_response()
}

pub(crate) fn endpoint_credential(
    headers: &HeaderMap,
    id: Option<&str>,
    secret: Option<&str>,
) -> Result<Option<(Uuid, Option<String>, &'static str)>> {
    if headers.contains_key(header::AUTHORIZATION) {
        if headers.get_all(header::AUTHORIZATION).iter().count() != 1 || secret.is_some() {
            return Err(Error::bad("invalid_request"));
        }
        let Some((client, proof)) = client_credential(headers) else {
            return Ok(None);
        };
        if id.is_some_and(|value| value.parse::<Uuid>().ok() != Some(client)) {
            return Err(Error::bad("invalid_request"));
        }
        return Ok(Some((client, Some(proof), "client_secret_basic")));
    }
    let Some(client) = id.and_then(|value| value.parse::<Uuid>().ok()) else {
        return Ok(None);
    };
    if secret.is_some_and(|value| value.len() != 43 || !pkce(value)) {
        return Ok(None);
    }
    Ok(Some((
        client,
        secret.map(str::to_owned),
        if secret.is_some() {
            "client_secret_post"
        } else {
            "none"
        },
    )))
}

#[derive(sqlx::FromRow)]
pub(crate) struct AuthenticatedClient {
    #[sqlx(flatten)]
    secrets: secret_rotation::SecretDigests,
    allow_no_pkce: bool,
    pub(crate) enabled: bool,
    oidc_enabled: bool,
}

pub(crate) async fn authenticate_client(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    secret: Option<&str>,
    method: &str,
) -> Result<Option<AuthenticatedClient>> {
    let configured: Option<AuthenticatedClient> = sqlx::query_as(
        "SELECT secret_digest, CASE WHEN previous_secret_expires_at>clock_timestamp()
            THEN previous_secret_digest END AS previous_secret_digest, allow_no_pkce,enabled,oidc_enabled
         FROM oauth_clients WHERE project_id=$1 AND id=$2 AND token_auth_method=$3",
    )
    .bind(project)
    .bind(client)
    .bind(method)
    .fetch_optional(&mut **tx)
    .await?;
    Ok(configured.filter(|configured| configured.secrets.authenticates(secret)))
}

async fn exchange(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    form: std::result::Result<Form<Exchange>, axum::extract::rejection::FormRejection>,
) -> Result<Response> {
    let Form(input) = form.map_err(|_| Error::bad("invalid_request"))?;
    let Some((client, secret, method)) = endpoint_credential(
        &headers,
        input.client_id.as_deref(),
        input.client_secret.as_deref(),
    )?
    else {
        return Ok(invalid_client());
    };
    let mut tx = project::active(&app, &project).await?;
    let Some(configured) =
        authenticate_client(&mut tx, project.id, client, secret.as_deref(), method).await?
    else {
        return Ok(invalid_client());
    };
    let mcp_only =
        input.resource.is_some() || input.grant_type == "refresh_token" || !configured.oidc_enabled;
    let resolved_code = if !mcp_only
        && input.grant_type == "authorization_code"
        && let Some(code) = input.code.as_deref()
    {
        mcp::code_target(&mut tx, project.id, client, code).await?
    } else {
        None
    };
    if mcp_only || resolved_code.is_some() {
        return mcp::exchange(
            &app,
            &project,
            tx,
            client,
            configured.enabled,
            method == "none",
            &input,
            resolved_code,
        )
        .await;
    }
    let AuthenticatedClient {
        enabled,
        allow_no_pkce,
        ..
    } = configured;
    if input.grant_type != "authorization_code" {
        return Err(Error::bad("unsupported_grant_type"));
    }
    let invalid = || Error::bad("invalid_grant");
    let code = input
        .code
        .as_deref()
        .ok_or_else(|| Error::bad("invalid_request"))?;
    let redirect = input
        .redirect_uri
        .as_deref()
        .ok_or_else(|| Error::bad("invalid_request"))?;
    let proof = digest(code);
    let (user, session, SqlJson(request)): (Uuid, Vec<u8>, SqlJson<Authorization>) =
        sqlx::query_as(
            "SELECT c.user_id,c.session_digest,c.request FROM authorization_codes c
         JOIN project_sessions s ON s.project_id=c.project_id AND s.digest=c.session_digest
         WHERE c.project_id=$1 AND c.digest=$2 AND c.client_id=$3 AND c.expires_at>clock_timestamp()
         AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '7 days'",
        )
        .bind(project.id)
        .bind(&proof)
        .bind(client)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(invalid)?;
    let valid_verifier = match (
        request.code_challenge.as_deref(),
        input.code_verifier.as_deref(),
    ) {
        (Some(challenge), Some(verifier))
            if (43..=128).contains(&verifier.len()) && pkce(verifier) =>
        {
            security::equal(challenge.as_bytes(), encode(&digest(verifier)).as_bytes())
        }
        (None, None) => allow_no_pkce,
        _ => false,
    };
    if !enabled
        || redirect != request.redirect_uri
        || !valid_verifier
        || !redirect_uris::matches(&mut tx, project.id, client, method == "none", redirect).await?
        || !website_access::assigned(&mut tx, project.id, client, user).await?
    {
        return Err(invalid());
    }
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await?;
    let expiry = now + signing_keys::TOKEN_LIFETIME;
    let signer = signing_keys::ActiveSigner::load(&mut tx, project.id).await?;
    let mut claims =
        json!({"iss":project.origin()?,"sub":user,"aud":client,"iat":now,"exp":expiry});
    if let Some(nonce) = request.nonce {
        claims["nonce"] = json!(nonce);
    }
    let id_token = signer
        .issue(&mut tx, &app, project.id, "JWT", claims, expiry)
        .await?;
    let access = token();
    let scope = request.scope.ok_or_else(Error::internal)?;
    // Consume the code atomically after signing. A concurrent exchange can sign
    // the same claims, but only the transaction that consumes the code can return them.
    let consumed = sqlx::query(
        "DELETE FROM authorization_codes c USING project_sessions s
        WHERE c.project_id=$1 AND c.digest=$2 AND c.expires_at>clock_timestamp()
        AND (s.project_id,s.user_id,s.digest)=(c.project_id,c.user_id,c.session_digest)
        AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '7 days'",
    )
    .bind(project.id)
    .bind(proof)
    .execute(&mut *tx)
    .await?;
    if consumed.rows_affected() == 0 {
        return Err(invalid());
    }
    sqlx::query("INSERT INTO access_tokens (project_id,digest,client_id,user_id,session_digest,scope) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(project.id).bind(digest(&access)).bind(client).bind(user).bind(session).bind(&scope).execute(&mut *tx).await?;
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, user),
        "oidc.tokens_issued",
        &client.to_string(),
    )
    .await?;
    tx.commit().await?;
    let response = json!({
        "token_type": "Bearer",
        "expires_in": 300,
        "access_token": access,
        "id_token": id_token,
        "scope": scope,
    });
    Ok((CREDENTIAL_RESPONSE_HEADERS, Json(response)).into_response())
}

async fn userinfo(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
) -> Result<Response> {
    let invalid = || {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer error=\"invalid_token\"")],
        )
            .into_response()
    };
    let value = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_once(' '));
    let Some((_, bearer)) =
        value.filter(|(scheme, t)| scheme.eq_ignore_ascii_case("Bearer") && t.len() == 43)
    else {
        return Ok(invalid());
    };
    let mut tx = project::active(&app, &project).await?;
    #[derive(sqlx::FromRow)]
    struct UserInfo {
        user_id: Uuid,
        scope: String,
        email: String,
        display_name: Option<String>,
        username: Option<String>,
    }
    let row: Option<UserInfo> = sqlx::query_as(
        "SELECT t.user_id,t.scope,u.email,u.display_name,u.username FROM access_tokens t
        JOIN project_users u ON u.project_id=t.project_id AND u.id=t.user_id
        JOIN project_sessions s ON s.project_id=t.project_id AND s.digest=t.session_digest
        JOIN oauth_clients c ON (c.project_id,c.id)=(t.project_id,t.client_id)
        WHERE t.project_id=$1 AND t.digest=$2 AND t.expires_at>clock_timestamp() AND c.enabled AND c.oidc_enabled
        AND EXISTS (SELECT 1 FROM website_access_sources w
            WHERE (w.project_id,w.client_id,w.user_id)=(t.project_id,t.client_id,t.user_id))
        AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '7 days'",
    )
    .bind(project.id)
    .bind(digest(bearer))
    .fetch_optional(&mut *tx)
    .await?;
    tx.commit().await?;
    let Some(UserInfo {
        user_id,
        scope,
        email,
        display_name,
        username,
    }) = row
    else {
        return Ok(invalid());
    };
    let mut claims = json!({"sub":user_id});
    if scope.split(' ').any(|s| s == "profile") {
        if let Some(username) = username {
            claims["preferred_username"] = json!(username);
        }
        if let Some(display_name) = display_name {
            claims["name"] = json!(display_name);
        }
    }
    if scope.split(' ').any(|s| s == "email") {
        claims["email"] = json!(email);
        claims["email_verified"] = json!(false);
    }
    Ok(Json(claims).into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forwards_well_formed_locale_tags_independently_of_translation_support() {
        for invalid in [
            "en-US-FR",
            "de-u",
            "ja_JP",
            "zh-<script>",
            "en-oxendict-oxendict",
            "fr-u-ca-u-nu",
        ] {
            assert!(!language_tag(invalid), "{invalid}");
        }
        assert_eq!(
            locale_query(Some("ja-JP i-klingon en-US-FR zh-Hans-SG en-GB-u-nu-latn")),
            "&ui_locales=ja-JP+i-klingon+zh-Hans-SG+en-GB-u-nu-latn"
        );
        assert!(locale_query(Some(&"en ".repeat(100))).is_empty());
    }

    #[test]
    fn decodes_form_encoded_basic_credentials() {
        let id = "8e7e89d6-8d66-488d-8892-72179bf833f1";
        let secret = "a_-".repeat(14) + "z";
        let form = format!(
            "{}:{}",
            id.replace('-', "%2D"),
            secret.replace('_', "%5F").replace('-', "%2D")
        );
        let mut headers = HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            format!("Basic {}", STANDARD.encode(form)).parse().unwrap(),
        );
        assert_eq!(
            client_credential(&headers),
            Some((id.parse().unwrap(), secret))
        );
    }
}
