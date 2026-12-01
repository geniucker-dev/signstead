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
        .route("/oauth/token", post(exchange))
        .route("/oauth/userinfo", get(userinfo).post(userinfo))
}

fn public(body: Value) -> Response {
    (
        [
            (header::CACHE_CONTROL, "public, max-age=60"),
            (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
        ],
        Json(body),
    )
        .into_response()
}

async fn discovery(
    State(app): State<App>,
    Extension(project): Extension<Project>,
) -> Result<Response> {
    let tx = project::active(&app, &project).await?;
    tx.commit().await?;
    let iss = project.origin()?;
    Ok(public(json!({
        "issuer":iss,
        "authorization_endpoint":format!("{iss}/oauth/authorize"),
        "token_endpoint":format!("{iss}/oauth/token"),
        "userinfo_endpoint":format!("{iss}/oauth/userinfo"),
        "jwks_uri":format!("{iss}/oauth/jwks"),
        "response_types_supported":["code"],
        "response_modes_supported":["query"],
        "grant_types_supported":["authorization_code"],
        "token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"],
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
    let offline: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM mcp_clients c JOIN mcp_resources r
            ON (r.project_id,r.id)=(c.project_id,c.resource_id)
            WHERE c.project_id=$1 AND c.enabled AND c.allow_offline AND r.enabled)",
    )
    .bind(project.id)
    .fetch_one(&mut *tx)
    .await?;
    let mut grants = vec!["authorization_code"];
    if offline {
        grants.push("refresh_token");
    }
    tx.commit().await?;
    let iss = project.origin()?;
    Ok(public(
        json!({"issuer":iss,"authorization_endpoint":format!("{iss}/oauth/authorize"),
        "token_endpoint":format!("{iss}/oauth/token"),"introspection_endpoint":format!("{iss}/oauth/introspect"),
        "revocation_endpoint":format!("{iss}/oauth/revoke"),"revocation_endpoint_auth_methods_supported":["client_secret_basic"],
        "jwks_uri":format!("{iss}/oauth/jwks"),"response_types_supported":["code"],"response_modes_supported":["query"],
        "grant_types_supported":grants,"token_endpoint_auth_methods_supported":["client_secret_basic","client_secret_post"],
        "introspection_endpoint_auth_methods_supported":["client_secret_basic"],"code_challenge_methods_supported":["S256"],
        "request_uri_parameter_supported":false,"authorization_response_iss_parameter_supported":true}),
    ))
}

async fn jwks(State(app): State<App>, Extension(project): Extension<Project>) -> Result<Response> {
    let mut tx = project::active(&app, &project).await?;
    let keys: Vec<Value> = sqlx::query_scalar(
        "SELECT jwk FROM signing_keys WHERE project_id=$1
        AND state IN ('next','active','retiring') ORDER BY published_at,kid",
    )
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
            || !matches!(self.prompt.as_deref(), None | Some("none" | "login"))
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
    let mut url = Url::parse(redirect_uri).map_err(|_| Error::internal())?;
    url.query_pairs_mut()
        .append_pair(key, value)
        .append_pair("iss", project.origin()?);
    if let Some(state) = state.filter(|state| state.len() <= 1024) {
        url.query_pairs_mut().append_pair("state", state);
    }
    Ok(Redirect::to(url.as_str()).into_response())
}

pub(crate) fn pkce(value: &str) -> bool {
    value
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || b"-._~".contains(&c))
}

async fn matches_client(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    redirect_uri: &str,
) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM clients WHERE project_id=$1 AND id=$2 AND redirect_uri=$3)",
    )
    .bind(project)
    .bind(client)
    .bind(redirect_uri)
    .fetch_one(&mut **tx)
    .await?)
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
    let allow_no_pkce: Option<bool> = sqlx::query_scalar(
        "SELECT allow_no_pkce FROM clients WHERE project_id=$1 AND id=$2 AND redirect_uri=$3",
    )
    .bind(project.id)
    .bind(client)
    .bind(redirect_uri)
    .fetch_optional(&mut *tx)
    .await?;
    if allow_no_pkce.is_none() {
        let known: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM mcp_clients
            WHERE project_id=$1 AND id=$2 AND redirect_uri=$3)",
        )
        .bind(project.id)
        .bind(client)
        .bind(redirect_uri)
        .fetch_one(&mut *tx)
        .await?;
        if !known {
            return Ok(invalid_route());
        }
    }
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
    let Some(allow_no_pkce) = allow_no_pkce else {
        return mcp::authorize(&app, &project, tx, client, redirect_uri, fields).await;
    };
    let Ok(input) = serde_json::from_value::<Authorization>(Value::Object(fields)) else {
        return authorization_redirect(
            redirect_uri,
            unique("state"),
            &project,
            "error",
            "invalid_request",
        );
    };
    if let Some(error) = input.validation_error(allow_no_pkce) {
        return input.redirect(&project, "error", error);
    }
    let active_session = project::session(&mut tx, &headers, project.id).await?;
    if input.prompt.as_deref() != Some("login")
        && let Some((user, ref session)) = active_session
    {
        if website_access::assigned(&mut tx, project.id, input.client_id, user).await? {
            return issue_code(tx, &project, input, user, session.clone()).await;
        }
        if input.prompt.as_deref() == Some("none") {
            return input.redirect(&project, "error", "access_denied");
        }
    }
    if input.prompt.as_deref() == Some("none") {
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

fn login_location(transaction: &str, request: &Authorization) -> String {
    let lang = request.ui_locales.as_deref().and_then(|locales| {
        locales.split_ascii_whitespace().find_map(|locale| {
            match locale.to_ascii_lowercase().as_str() {
                "zh" | "zh-cn" | "zh-hans" => Some("zh-CN"),
                "en" | "en-us" | "en-gb" => Some("en"),
                _ => None,
            }
        })
    });
    let mut location = format!("/login?transaction={transaction}");
    if let Some(lang) = lang {
        location.push_str(&format!("&lang={lang}"));
    }
    location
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
    if request.prompt.as_deref() == Some("login") {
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
    let client: String = sqlx::query_scalar(
        "SELECT name FROM clients WHERE project_id=$1 AND id=$2 AND redirect_uri=$3",
    )
    .bind(project.id)
    .bind(request.client_id)
    .bind(&request.redirect_uri)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| Error::bad("invalid_authorization"))?;
    let session =
        authorized_session(&mut tx, &headers, project.id, &input.transaction, &request).await?;
    let (status, email, review) = if let Some((user, session)) = session {
        sqlx::query("UPDATE authorizations SET member_id=$3 WHERE project_id=$1 AND digest=$2")
            .bind(project.id)
            .bind(digest(&input.transaction))
            .bind(user)
            .execute(&mut *tx)
            .await?;
        let email: String =
            sqlx::query_scalar("SELECT email FROM project_users WHERE project_id=$1 AND id=$2")
                .bind(project.id)
                .bind(user)
                .fetch_one(&mut *tx)
                .await?;
        let status =
            if website_access::assigned(&mut tx, project.id, request.client_id, user).await? {
                "ready"
            } else {
                "denied"
            };
        let review = (status == "ready")
            .then(|| security::authorization_review(&input.transaction, &session));
        (status, Some(email), review)
    } else {
        ("login", None, None)
    };
    tx.commit().await?;
    Ok(Json(
        json!({"status":status,"email":email,"client":client,"review":review}),
    ))
}

async fn cancel_authorization(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Continuation>,
) -> Result<Response> {
    let mut tx = project::active(&app, &project).await?;
    let request = authorization_request(&mut tx, project.id, &headers, &input.transaction).await?;
    if !matches_client(
        &mut tx,
        project.id,
        request.client_id,
        &request.redirect_uri,
    )
    .await?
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
    if !matches_client(
        &mut tx,
        project.id,
        request.client_id,
        &request.redirect_uri,
    )
    .await?
    {
        return Ok(invalid());
    }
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
        Some(user),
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

async fn exchange(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    form: std::result::Result<Form<Exchange>, axum::extract::rejection::FormRejection>,
) -> Result<Response> {
    let Form(input) = form.map_err(|_| Error::bad("invalid_request"))?;
    let credential = if headers.contains_key(header::AUTHORIZATION) {
        if headers.get_all(header::AUTHORIZATION).iter().count() != 1
            || input.client_secret.is_some()
        {
            return Err(Error::bad("invalid_request"));
        }
        let Some((id, secret)) = client_credential(&headers) else {
            return Ok(invalid_client());
        };
        if input
            .client_id
            .as_deref()
            .is_some_and(|body_id| body_id.parse::<Uuid>().ok() != Some(id))
        {
            return Err(Error::bad("invalid_request"));
        }
        Some((id, secret, "client_secret_basic"))
    } else {
        input
            .client_id
            .as_deref()
            .and_then(|id| id.parse().ok())
            .zip(input.client_secret.clone())
            .map(|(id, secret)| (id, secret, "client_secret_post"))
    };
    let Some((client, secret, method)) = credential else {
        return Ok(invalid_client());
    };
    if secret.len() != 43 || !pkce(&secret) {
        return Ok(invalid_client());
    }
    let mut tx = if input.grant_type == "refresh_token" {
        project::changing_session(&app, &project).await?
    } else {
        project::active(&app, &project).await?
    };
    #[derive(sqlx::FromRow)]
    struct WebsiteCredential {
        #[sqlx(flatten)]
        secrets: secret_rotation::SecretDigests,
        allow_no_pkce: bool,
    }
    let expected: Option<WebsiteCredential> = sqlx::query_as(
        "SELECT secret_digest,
        CASE WHEN previous_secret_expires_at>clock_timestamp() THEN previous_secret_digest END AS previous_secret_digest,
        allow_no_pkce FROM clients WHERE project_id=$1 AND id=$2 AND token_auth_method=$3",
    ).bind(project.id).bind(client).bind(method).fetch_optional(&mut *tx).await?;
    let Some(WebsiteCredential {
        secrets,
        allow_no_pkce,
    }) = expected
    else {
        return mcp::exchange(&project, tx, client, &secret, method, &input).await;
    };
    if input.resource.is_some() {
        return Err(Error::bad("invalid_request"));
    }
    if !secrets.matches(&secret) {
        return Ok(invalid_client());
    }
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
         AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '7 days'
         FOR UPDATE OF c,s",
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
    if redirect != request.redirect_uri
        || !valid_verifier
        || !website_access::assigned(&mut tx, project.id, client, user).await?
    {
        return Err(invalid());
    }
    let now: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await?;
    let expiry = now + signing_keys::TOKEN_LIFETIME;
    let (kid, version, envelope): (Uuid, i32, Vec<u8>) = sqlx::query_as(
        "UPDATE signing_keys SET last_token_expires=GREATEST(last_token_expires,$2)
            WHERE project_id=$1 AND state='active' RETURNING kid,kek_version,encrypted_key",
    )
    .bind(project.id)
    .bind(expiry)
    .fetch_one(&mut *tx)
    .await?;
    let der = security::decrypt(
        app.0.keys.key(version)?,
        version,
        project.id,
        kid,
        &envelope,
    )?;
    let mut header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::RS256);
    header.kid = Some(kid.to_string());
    let mut claims =
        json!({"iss":project.origin()?,"sub":user,"aud":client,"iat":now,"exp":expiry});
    if let Some(nonce) = request.nonce {
        claims["nonce"] = json!(nonce);
    }
    let id_token = jsonwebtoken::encode(
        &header,
        &claims,
        &jsonwebtoken::EncodingKey::from_rsa_der(&der),
    )
    .map_err(|_| Error::internal())?;
    let access = token();
    let scope = request.scope.ok_or_else(Error::internal)?;
    sqlx::query("DELETE FROM authorization_codes WHERE project_id=$1 AND digest=$2")
        .bind(project.id)
        .bind(proof)
        .execute(&mut *tx)
        .await?;
    sqlx::query("INSERT INTO access_tokens (project_id,digest,client_id,user_id,session_digest,scope) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(project.id).bind(digest(&access)).bind(client).bind(user).bind(session).bind(&scope).execute(&mut *tx).await?;
    audit(
        &mut tx,
        Some(project.id),
        Some(user),
        "oidc.tokens_issued",
        &client.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"token_type":"Bearer","expires_in":300,"access_token":access,"id_token":id_token,"scope":scope})).into_response())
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

        WHERE t.project_id=$1 AND t.digest=$2 AND t.expires_at>clock_timestamp()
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
