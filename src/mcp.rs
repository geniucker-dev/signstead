use crate::*;
use axum::{Extension, Form, extract::Query, routing::post};
use security::{digest, token};
use sqlx::types::Json as Stored;
use std::collections::BTreeSet;

pub(crate) mod admin;
pub(crate) mod personal_tokens;
mod refresh;
mod registration;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/project/mcp/consent", get(context).post(decide))
        .route("/api/project/mcp/switch-account", post(switch_account))
        .route("/api/project/mcp/connections", post(disconnect))
        .route("/oauth/register", post(registration::register))
        .route("/oauth/introspect", post(introspect))
        .route("/oauth/revoke", post(revoke))
}

#[derive(Serialize, Deserialize)]
struct Requested {
    redirect_uri: String,
    state: String,
    resource: String,
    challenge: String,
    scopes: Vec<String>,
    #[serde(default)]
    offline_requested: bool,
    #[serde(default)]
    oidc_scopes: Vec<String>,
    #[serde(default, with = "jsonb_nonce")]
    nonce: Option<String>,
    #[serde(default)]
    prompt_login: bool,
}

mod jsonb_nonce {
    use crate::security;
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error};

    #[derive(Serialize, Deserialize)]
    struct Encoded {
        b64: String,
    }

    pub(super) fn serialize<S: Serializer>(
        nonce: &Option<String>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        // PostgreSQL jsonb rejects U+0000 in strings.
        nonce
            .as_ref()
            .map(|nonce| Encoded {
                b64: security::encode(nonce.as_bytes()),
            })
            .serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<String>, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum StoredNonce {
            Plain(String),
            Encoded(Encoded),
        }

        match Option::<StoredNonce>::deserialize(deserializer)? {
            None => Ok(None),
            Some(StoredNonce::Plain(nonce)) => Ok(Some(nonce)),
            Some(StoredNonce::Encoded(encoded)) => {
                let bytes = URL_SAFE_NO_PAD
                    .decode(encoded.b64)
                    .map_err(D::Error::custom)?;
                String::from_utf8(bytes).map(Some).map_err(D::Error::custom)
            }
        }
    }
}

impl Requested {
    fn reply(&self, project: &Project, key: &str, value: &str) -> Result<Response> {
        oidc::authorization_redirect(&self.redirect_uri, Some(&self.state), project, key, value)
    }
}

fn scope_tokens(raw: &str) -> Option<Vec<&str>> {
    if raw.len() > 2048 {
        return None;
    }
    // RFC 6749 §3.3 permits a single ASCII space between nonempty tokens.
    let tokens: Vec<_> = raw.split(' ').collect();
    tokens
        .iter()
        .all(|token| {
            !token.is_empty()
                && token
                    .bytes()
                    .all(|byte| matches!(byte, b'!' | b'#'..=b'[' | b']'..=b'~'))
        })
        .then_some(tokens)
}

const OIDC_SCOPES: [&str; 3] = ["openid", "profile", "email"];

fn partition_scopes(mut tokens: Vec<&str>) -> (bool, Vec<String>, Vec<&str>) {
    let offline = tokens.contains(&"offline_access");
    let identity = OIDC_SCOPES
        .into_iter()
        .filter(|scope| tokens.contains(scope))
        .map(str::to_owned)
        .collect();
    tokens.retain(|scope| *scope != "offline_access" && !OIDC_SCOPES.contains(scope));
    (offline, identity, tokens)
}

pub(super) fn scopes(raw: &str) -> Option<Vec<String>> {
    operation_scopes(scope_tokens(raw)?)
}

fn operation_scopes(tokens: Vec<&str>) -> Option<Vec<String>> {
    let parsed: BTreeSet<_> = tokens.into_iter().collect();
    if parsed.is_empty()
        || parsed.len() > 24
        || parsed.iter().any(|scope| {
            scope.len() > 64
                || matches!(*scope, "openid" | "profile" | "email" | "offline_access")
                || !scope
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b".:_-".contains(&byte))
        })
    {
        return None;
    }
    Some(parsed.into_iter().map(str::to_owned).collect())
}

async fn eligible(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    resource: Uuid,
    user: Uuid,
    requested: &[String],
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT scope FROM mcp_eligible_scopes WHERE project_id=$1 AND client_id=$2
        AND resource_id=$3 AND user_id=$4 AND scope=ANY($5) ORDER BY scope COLLATE \"C\"",
    )
    .bind(project)
    .bind(client)
    .bind(resource)
    .bind(user)
    .bind(requested)
    .fetch_all(&mut **tx)
    .await?)
}

pub(crate) enum NarrowTarget<'a> {
    #[allow(dead_code)] // Available for project-wide scope changes.
    Project,
    Users {
        ids: &'a [Uuid],
        resource: Option<Uuid>,
    },
    Resource(Uuid),
    Client {
        id: Uuid,
        resource: Option<Uuid>,
    },
}

// Call while holding the project write lock after removing a permission source.
// Narrow existing consent permanently so re-granting a scope requires fresh consent.
pub(crate) async fn narrow(tx: &mut Tx<'_>, project: Uuid, target: NarrowTarget<'_>) -> Result<()> {
    let (users, resource, client) = match target {
        NarrowTarget::Project => (None, None, None),
        NarrowTarget::Users { ids: [], .. } => return Ok(()),
        NarrowTarget::Users { ids, resource } => (Some(ids), resource, None),
        NarrowTarget::Resource(id) => (None, Some(id), None),
        NarrowTarget::Client { id, resource } => (None, resource, Some(id)),
    };
    const FILTER: &str = "g.project_id = $1
        AND ($2::uuid[] IS NULL OR g.user_id = ANY($2))
        AND ($3::uuid IS NULL OR g.resource_id = $3)
        AND ($4::uuid IS NULL OR g.client_id = $4)";
    sqlx::query(&format!(
        r#"WITH retained AS MATERIALIZED (
            SELECT g.project_id, g.id,
                   ARRAY(
                       SELECT e.scope
                       FROM mcp_eligible_scopes e
                       WHERE (e.project_id, e.client_id, e.resource_id, e.user_id) =
                             (g.project_id, g.client_id, g.resource_id, g.user_id)
                         AND e.scope = ANY(g.scopes)
                       ORDER BY e.scope COLLATE "C"
                   ) AS scopes
            FROM mcp_grants g
            WHERE {FILTER}
        )
        UPDATE mcp_grants g SET scopes = r.scopes
        FROM retained r
        WHERE (g.project_id, g.id) = (r.project_id, r.id)
          AND g.scopes IS DISTINCT FROM r.scopes"#
    ))
    .bind(project)
    .bind(users)
    .bind(resource)
    .bind(client)
    .execute(&mut **tx)
    .await?;
    sqlx::query(&format!(
        "DELETE FROM mcp_grants g WHERE {FILTER} AND cardinality(g.scopes) = 0"
    ))
    .bind(project)
    .bind(users)
    .bind(resource)
    .bind(client)
    .execute(&mut **tx)
    .await?;
    if !matches!(target, NarrowTarget::Client { .. }) {
        personal_tokens::revoke_lost_scopes(tx, project, users, resource).await?;
    }
    Ok(())
}

// Use the post-update client scopes while holding the project write lock.
pub(crate) async fn invalidate_narrowed_requests(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
    client: Option<Uuid>,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM mcp_requests q
        WHERE q.project_id=$1 AND q.resource_id=$2 AND ($3::uuid IS NULL OR q.client_id=$3)
          AND EXISTS (
              SELECT FROM jsonb_array_elements_text(q.request->'scopes') AS requested(scope)
              WHERE NOT EXISTS (
                  SELECT FROM client_resource_scopes s
                  WHERE (s.project_id,s.client_id,s.resource_id,s.scope)=(q.project_id,q.client_id,q.resource_id,requested.scope)
              )
          )",
    )
    .bind(project)
    .bind(resource)
    .bind(client)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

fn browser_cookie(id: &str) -> String {
    format!("__Host-signstead-mcp-{id}")
}

#[derive(sqlx::FromRow)]
pub(crate) struct ResourceTarget {
    id: Uuid,
    uri: String,
    enabled: bool,
    allow_offline: bool,
    access_token_format: String,
    jwt_include_email: bool,
}

async fn targets(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    uri: Option<&str>,
) -> Result<Vec<ResourceTarget>> {
    Ok(sqlx::query_as(
        "SELECT r.id,r.uri,r.enabled,a.allow_offline,r.access_token_format,r.jwt_include_email
         FROM api_resources r
         JOIN client_resource_access a ON (a.project_id,a.resource_id)=(r.project_id,r.id)
         WHERE r.project_id=$1 AND a.client_id=$2 AND ($3::text IS NULL OR r.uri COLLATE \"C\"=$3)
         LIMIT 2",
    )
    .bind(project)
    .bind(client)
    .bind(uri)
    .fetch_all(&mut **tx)
    .await?)
}

#[cfg(test)]
tokio::task_local! {
    pub(crate) static CREDENTIAL_TARGET_LOOKUPS: std::cell::Cell<usize>;
}

async fn credential_target(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    credential: &str,
    refresh: bool,
) -> Result<Option<ResourceTarget>> {
    #[cfg(test)]
    let _ = CREDENTIAL_TARGET_LOOKUPS.try_with(|lookups| lookups.set(lookups.get() + 1));
    let table = if refresh {
        "mcp_refresh_tokens"
    } else {
        "mcp_codes"
    };
    Ok(sqlx::query_as(&format!(
        "SELECT r.id,r.uri,r.enabled,a.allow_offline,r.access_token_format,r.jwt_include_email
         FROM {table} t JOIN mcp_grants g ON (g.project_id,g.id)=(t.project_id,t.grant_id)
         JOIN client_resource_access a ON (a.project_id,a.client_id,a.resource_id)=(g.project_id,g.client_id,g.resource_id)
         JOIN api_resources r ON (r.project_id,r.id)=(a.project_id,a.resource_id)
         WHERE t.project_id=$1 AND t.digest=$2 AND g.client_id=$3",
    ))
    .bind(project)
    .bind(digest(credential))
    .bind(client)
    .fetch_optional(&mut **tx)
    .await?)
}

pub(crate) async fn code_target(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    code: &str,
) -> Result<Option<ResourceTarget>> {
    credential_target(tx, project, client, code, false).await
}

fn strict_form_param_utf8(raw_query: Option<&str>, target_key: &str) -> bool {
    raw_query
        .unwrap_or_default()
        .split('&')
        .filter(|part| !part.is_empty())
        .all(|part| {
            let (key, value) = part.split_once('=').unwrap_or((part, ""));
            let key = key.replace('+', " ");
            if !percent_encoding::percent_decode(key.as_bytes()).eq(target_key.bytes()) {
                return true;
            }
            let value = value.replace('+', " ");
            percent_encoding::percent_decode(value.as_bytes())
                .decode_utf8()
                .is_ok()
        })
}

pub(crate) async fn authorize(
    app: &App,
    project: &Project,
    mut tx: Tx<'_>,
    client: Uuid,
    enabled: bool,
    redirect: &str,
    fields: serde_json::Map<String, Value>,
    raw_query: Option<&str>,
) -> Result<Response> {
    let field = |key| fields.get(key).and_then(Value::as_str);
    let state = field("state");
    let reply = |error| oidc::authorization_redirect(redirect, state, project, "error", error);
    if !enabled {
        return reply("unauthorized_client");
    }
    if field("response_type") != Some("code") {
        return reply("unsupported_response_type");
    }
    let mut targets = targets(&mut tx, project.id, client, field("resource")).await?;
    if targets.len() != 1 {
        return reply("invalid_target");
    }
    let ResourceTarget {
        id: resource_id,
        uri,
        enabled: resource_enabled,
        allow_offline,
        ..
    } = targets.remove(0);
    if !resource_enabled {
        return reply("unauthorized_client");
    }
    let (Some(state), Some(challenge)) = (
        state.filter(|s| !s.is_empty() && s.len() <= 1024),
        field("code_challenge").filter(|s| {
            s.len() == 43
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        }),
    ) else {
        return reply("invalid_request");
    };
    if field("code_challenge_method") != Some("S256")
        || field("response_mode").is_some_and(|mode| mode != "query")
        || [
            "request",
            "request_uri",
            "id_token_hint",
            "max_age",
            "claims",
        ]
        .iter()
        .any(|k| fields.contains_key(*k))
    {
        return reply("invalid_request");
    }
    let tokens = match field("scope") {
        Some(raw) => match scope_tokens(raw) {
            Some(tokens) => tokens,
            None => return reply("invalid_scope"),
        },
        None => Vec::new(),
    };
    let (offline_requested, oidc_scopes, operations) = partition_scopes(tokens);
    if (offline_requested && !allow_offline)
        || oidc_scopes.first().is_some_and(|scope| scope != "openid")
    {
        return reply("invalid_scope");
    }
    let permitted: Vec<String> = sqlx::query_scalar(
        "SELECT scope FROM client_resource_scopes WHERE project_id=$1
         AND client_id=$2 AND resource_id=$3 ORDER BY scope COLLATE \"C\"",
    )
    .bind(project.id)
    .bind(client)
    .bind(resource_id)
    .fetch_all(&mut *tx)
    .await?;
    let scopes = if !fields.contains_key("scope")
        || (offline_requested && oidc_scopes.is_empty() && operations.is_empty())
    {
        permitted
    } else {
        match operation_scopes(operations) {
            Some(requested) if requested.iter().all(|scope| permitted.contains(scope)) => requested,
            _ => return reply("invalid_scope"),
        }
    };
    if scopes.is_empty() {
        return reply("invalid_scope");
    }
    if fields.contains_key("nonce") && !strict_form_param_utf8(raw_query, "nonce") {
        return reply("invalid_request");
    }
    let nonce = match field("nonce") {
        None if !fields.contains_key("nonce") => None,
        Some(nonce) if !oidc_scopes.is_empty() && !nonce.is_empty() && nonce.len() <= 512 => {
            Some(nonce.to_owned())
        }
        _ => return reply("invalid_request"),
    };
    let prompt_login = match field("prompt") {
        None | Some("consent") => false,
        Some("none") => return reply("consent_required"),
        Some("login" | "login consent" | "consent login") => true,
        _ => return reply("invalid_request"),
    };
    if app
        .limit(Some(project.id), "mcp.authorize", &client.to_string())
        .is_err()
    {
        return reply("temporarily_unavailable");
    }
    let id = token();
    let browser = token();
    let request = Requested {
        redirect_uri: redirect.into(),
        state: state.into(),
        resource: uri,
        challenge: challenge.into(),
        scopes,
        offline_requested,
        oidc_scopes,
        nonce,
        prompt_login,
    };
    sqlx::query("INSERT INTO mcp_requests (project_id,digest,browser_digest,client_id,resource_id,request) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(project.id).bind(digest(&id)).bind(digest(&browser)).bind(client).bind(resource_id).bind(Stored(request))
        .execute(&mut *tx).await?;
    tx.commit().await?;
    let mut response = Redirect::to(&format!(
        "/consent?transaction={id}{}",
        oidc::locale_query(field("ui_locales"))
    ))
    .into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        security::set_cookie(&browser_cookie(&id), &browser, 300)
            .parse()
            .map_err(|_| Error::internal())?,
    );
    Ok(response)
}

#[derive(Deserialize)]
struct Context {
    transaction: String,
}

#[derive(sqlx::FromRow)]
struct RequestRow {
    client_id: Uuid,
    resource_id: Uuid,
    client_name: String,
    resource_name: String,
    native: bool,
    uri: String,
    enabled: bool,
    allow_offline: bool,
    jwt_include_email: bool,
    request: Stored<Requested>,
}
async fn pending(
    tx: &mut Tx<'_>,
    project: Uuid,
    headers: &HeaderMap,
    id: &str,
) -> Result<RequestRow> {
    let invalid = || Error::bad("invalid_authorization");
    if id.len() != 43 || !oidc::pkce(id) {
        return Err(invalid());
    }
    let proof = security::cookie(headers, &browser_cookie(id)).ok_or_else(invalid)?;
    let row: RequestRow=sqlx::query_as("SELECT q.client_id,q.resource_id,c.name AS client_name,r.name AS resource_name,
        c.client_type='native_public' AS native,r.uri,c.enabled AND r.enabled AS enabled,a.allow_offline,r.jwt_include_email,q.request
        FROM mcp_requests q JOIN oauth_clients c ON (c.project_id,c.id)=(q.project_id,q.client_id)
        JOIN api_resources r ON (r.project_id,r.id)=(q.project_id,q.resource_id)
        JOIN client_resource_access a ON (a.project_id,a.client_id,a.resource_id)=(q.project_id,q.client_id,q.resource_id)
        WHERE q.project_id=$1 AND q.digest=$2 AND q.browser_digest=$3 AND q.expires_at>clock_timestamp()
        FOR UPDATE OF q").bind(project).bind(digest(id)).bind(digest(&proof)).fetch_optional(&mut **tx).await?.ok_or_else(invalid)?;
    if row.uri != row.request.0.resource
        || !redirect_uris::matches(
            tx,
            project,
            row.client_id,
            row.native,
            &row.request.0.redirect_uri,
        )
        .await?
    {
        return Err(invalid());
    }
    Ok(row)
}

async fn consent_session(
    tx: &mut Tx<'_>,
    project: Uuid,
    transaction: &str,
    prompt_login: bool,
    session: Option<(Uuid, Vec<u8>)>,
) -> Result<Option<(Uuid, Vec<u8>)>> {
    if prompt_login && let Some((_, session_digest)) = &session {
        let fresh: bool = sqlx::query_scalar(
            "SELECT s.authenticated_at >= q.expires_at - interval '5 minutes'
             FROM project_sessions s JOIN mcp_requests q USING (project_id)
             WHERE s.project_id=$1 AND s.digest=$2 AND q.digest=$3",
        )
        .bind(project)
        .bind(session_digest)
        .bind(digest(transaction))
        .fetch_one(&mut **tx)
        .await?;
        if !fresh {
            return Ok(None);
        }
    }
    Ok(session)
}

async fn context(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Query(input): Query<Context>,
) -> Result<Json<Value>> {
    let mut tx = project::active(&app, &project).await?;
    // Lock the session before the request in both browser handlers.
    let session = project::session(&mut tx, &headers, project.id).await?;
    let row = pending(&mut tx, project.id, &headers, &input.transaction).await?;
    let session = consent_session(
        &mut tx,
        project.id,
        &input.transaction,
        row.request.0.prompt_login,
        session,
    )
    .await?;
    let mut response = json!({"status":"login","client":row.client_name,"resource":row.resource_name,
        "uri":row.uri,"callback":row.request.0.redirect_uri,"project":project.name,"share_email":row.jwt_include_email,"oidc_scopes":row.request.0.oidc_scopes,"offline":row.allow_offline && row.request.0.offline_requested});
    if let Some((user, session)) = session {
        let email: String =
            sqlx::query_scalar("SELECT email FROM project_users WHERE project_id=$1 AND id=$2")
                .bind(project.id)
                .bind(user)
                .fetch_one(&mut *tx)
                .await?;
        response["email"] = json!(email);
        response["review"] = json!(security::authorization_review(&input.transaction, &session));
        let allowed = eligible(
            &mut tx,
            project.id,
            row.client_id,
            row.resource_id,
            user,
            &row.request.0.scopes,
        )
        .await?;
        response["status"] = json!(if row.enabled && allowed == row.request.0.scopes {
            "consent"
        } else {
            "unavailable"
        });
        let descriptions: Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('scope',scope,'description',description)
            FROM mcp_scopes WHERE project_id=$1 AND resource_id=$2 AND scope=ANY($3) ORDER BY scope COLLATE \"C\"")
            .bind(project.id).bind(row.resource_id).bind(&row.request.0.scopes).fetch_all(&mut *tx).await?;
        response["scopes"] = json!(descriptions);
    }
    tx.commit().await?;
    Ok(Json(response))
}

#[derive(Deserialize)]
struct Decision {
    transaction: String,
    review: Option<String>,
    allow: bool,
    #[serde(default)]
    offline: bool,
}

async fn decide(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Decision>,
) -> Result<Response> {
    let mut tx = project::changing_session(&app, &project).await?;
    let session = project::session(&mut tx, &headers, project.id).await?;
    let row = pending(&mut tx, project.id, &headers, &input.transaction).await?;
    let session = consent_session(
        &mut tx,
        project.id,
        &input.transaction,
        row.request.0.prompt_login,
        session,
    )
    .await?;
    if row.request.0.prompt_login && input.allow && session.is_none() {
        return Err(Error::unauthorized());
    }
    check_review(
        session.as_ref(),
        &input.transaction,
        input.review.as_deref(),
    )?;
    let request = row.request.0;
    if input.offline && !(input.allow && row.allow_offline && request.offline_requested) {
        return Err(Error::bad("invalid_authorization"));
    }
    let actor = session.as_ref().map(|(user, _)| *user);
    let result = if let Some((user, session)) = session.filter(|_| input.allow) {
        if !row.enabled
            || eligible(
                &mut tx,
                project.id,
                row.client_id,
                row.resource_id,
                user,
                &request.scopes,
            )
            .await?
                != request.scopes
        {
            request.reply(&project, "error", "access_denied")?
        } else {
            sqlx::query("DELETE FROM mcp_grants WHERE (project_id,user_id,client_id,resource_id)=($1,$2,$3,$4)")
                .bind(project.id).bind(user).bind(row.client_id).bind(row.resource_id).execute(&mut *tx).await?;
            let grant = Uuid::new_v4();
            sqlx::query("INSERT INTO mcp_grants (project_id,id,user_id,client_id,resource_id,scopes,offline_approved) VALUES ($1,$2,$3,$4,$5,$6,$7)")
                .bind(project.id).bind(grant).bind(user).bind(row.client_id).bind(row.resource_id).bind(&request.scopes).bind(input.offline)
                .execute(&mut *tx).await?;
            sqlx::query("UPDATE oauth_clients SET dynamic_approved=true WHERE project_id=$1 AND id=$2 AND dynamic AND NOT dynamic_approved")
                .bind(project.id).bind(row.client_id).execute(&mut *tx).await?;
            let code = token();
            sqlx::query("INSERT INTO mcp_codes (project_id,digest,grant_id,user_id,session_digest,request) VALUES ($1,$2,$3,$4,$5,$6)")
                .bind(project.id).bind(digest(&code)).bind(grant).bind(user).bind(session).bind(Stored(&request)).execute(&mut *tx).await?;
            audit(
                &mut tx,
                Some(project.id),
                AuditActor::project(project.id, user),
                if input.offline {
                    "mcp.offline_consent_granted"
                } else {
                    "mcp.consent_granted"
                },
                &grant.to_string(),
            )
            .await?;
            request.reply(&project, "code", &code)?
        }
    } else if input.allow {
        return Err(Error::unauthorized());
    } else {
        audit(
            &mut tx,
            Some(project.id),
            actor
                .map(|user| AuditActor::project(project.id, user))
                .unwrap_or(AuditActor::System),
            "mcp.consent_denied",
            &row.client_id.to_string(),
        )
        .await?;
        request.reply(&project, "error", "access_denied")?
    };
    sqlx::query("DELETE FROM mcp_requests WHERE project_id=$1 AND digest=$2")
        .bind(project.id)
        .bind(digest(&input.transaction))
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    let location = result
        .headers()
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .ok_or_else(Error::internal)?;
    let mut response = Json(json!({"location":location})).into_response();
    response.headers_mut().insert(
        header::SET_COOKIE,
        security::set_cookie(&browser_cookie(&input.transaction), "", 0)
            .parse()
            .map_err(|_| Error::internal())?,
    );
    Ok(response)
}

fn check_review(
    session: Option<&(Uuid, Vec<u8>)>,
    transaction: &str,
    review: Option<&str>,
) -> Result<()> {
    let matches = match (session, review) {
        (None, None) => true,
        (Some((_, session)), Some(proof)) => security::equal(
            proof.as_bytes(),
            security::authorization_review(transaction, session).as_bytes(),
        ),
        _ => false,
    };
    if !matches {
        return Err(Error(StatusCode::CONFLICT, "authorization_context_changed"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct SwitchAccount {
    transaction: String,
    review: String,
}

async fn switch_account(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<SwitchAccount>,
) -> Result<Response> {
    let mut tx = project::changing_session(&app, &project).await?;
    let session = project::session(&mut tx, &headers, project.id).await?;
    pending(&mut tx, project.id, &headers, &input.transaction).await?;
    check_review(session.as_ref(), &input.transaction, Some(&input.review))?;
    project::clear(&mut tx, &headers, project.id).await?;
    tx.commit().await?;
    Ok((
        [(
            header::SET_COOKIE,
            security::set_cookie(project::COOKIE, "", 0),
        )],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}

pub(crate) async fn exchange(
    app: &App,
    project: &Project,
    mut tx: Tx<'_>,
    client: Uuid,
    enabled: bool,
    native: bool,
    input: &oidc::Exchange,
    resolved_code: Option<ResourceTarget>,
) -> Result<Response> {
    if !matches!(
        input.grant_type.as_str(),
        "authorization_code" | "refresh_token"
    ) {
        return Err(Error::bad("unsupported_grant_type"));
    }
    let refresh = input.grant_type == "refresh_token";
    let invalid = || Error::bad("invalid_grant");
    let resource = if let Some(uri) = input.resource.as_deref() {
        targets(&mut tx, project.id, client, Some(uri))
            .await?
            .pop()
            .ok_or_else(|| Error::bad("invalid_target"))?
    } else if let Some(resource) = resolved_code {
        resource
    } else {
        let credential = if refresh {
            input.refresh_token.as_deref()
        } else {
            input.code.as_deref()
        };
        let credential = credential.ok_or_else(|| Error::bad("invalid_request"))?;
        credential_target(&mut tx, project.id, client, credential, refresh)
            .await?
            .ok_or_else(invalid)?
    };
    let resource_id = resource.id;
    if !enabled || !resource.enabled {
        return Err(invalid());
    }
    if refresh {
        if !resource.allow_offline {
            return Err(invalid());
        }
        return refresh::rotate(app, tx, project, client, &resource, input).await;
    }
    if input.refresh_token.is_some() {
        return Err(Error::bad("invalid_request"));
    }
    let code = input
        .code
        .as_deref()
        .ok_or_else(|| Error::bad("invalid_request"))?;
    let redirect = input
        .redirect_uri
        .as_deref()
        .ok_or_else(|| Error::bad("invalid_request"))?;
    let verifier = input
        .code_verifier
        .as_deref()
        .filter(|s| (43..=128).contains(&s.len()) && oidc::pkce(s))
        .ok_or_else(invalid)?;
    let proof = digest(code);
    // Replay revocation deletes the grant before cascading to its codes.
    // Take the parent lock before consuming the code or inserting children.
    let (grant, user, approved, offline_approved): (Uuid, Uuid, Vec<String>, bool) =
        sqlx::query_as(
            "SELECT g.id,g.user_id,g.scopes,g.offline_approved FROM mcp_grants g
        WHERE g.project_id=$1 AND g.client_id=$3 AND g.resource_id=$4 AND g.id=(
            SELECT grant_id FROM mcp_codes WHERE project_id=$1 AND digest=$2)
        FOR KEY SHARE OF g",
        )
        .bind(project.id)
        .bind(&proof)
        .bind(client)
        .bind(resource_id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(invalid)?;
    let Stored(request): Stored<Requested> = sqlx::query_scalar(
        "SELECT c.request FROM mcp_codes c
        JOIN project_sessions s ON (c.project_id,c.user_id,c.session_digest)=(s.project_id,s.user_id,s.digest)
        WHERE c.project_id=$1 AND c.digest=$2 AND c.grant_id=$3
        AND c.expires_at>clock_timestamp() AND s.expires_at>clock_timestamp()
        AND s.last_seen>clock_timestamp()-interval '7 days' FOR UPDATE OF c")
        .bind(project.id).bind(&proof).bind(grant)
        .fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
    if request.redirect_uri != redirect
        || !redirect_uris::matches(&mut tx, project.id, client, native, redirect).await?
        || request.resource != resource.uri
        || !security::equal(
            request.challenge.as_bytes(),
            security::encode(&digest(verifier)).as_bytes(),
        )
        || !request.scopes.iter().all(|scope| approved.contains(scope))
        || eligible(
            &mut tx,
            project.id,
            client,
            resource_id,
            user,
            &request.scopes,
        )
        .await?
            != request.scopes
    {
        return Err(invalid());
    }
    sqlx::query("DELETE FROM mcp_codes WHERE project_id=$1 AND digest=$2")
        .bind(project.id)
        .bind(proof)
        .execute(&mut *tx)
        .await?;
    let renewal = if request.offline_requested && offline_approved && resource.allow_offline {
        Some(refresh::start(&mut tx, project.id, grant, &request.oidc_scopes).await?)
    } else {
        None
    };
    let id_token = if request.oidc_scopes.iter().any(|scope| scope == "openid") {
        Some(issue_id_token(&mut tx, app, project, client, user, &request).await?)
    } else {
        None
    };
    let response = AccessGrant {
        id: grant,
        client,
        user,
        resource: &resource,
        scopes: &request.scopes,
    }
    .issue(&mut tx, app, project, renewal, id_token)
    .await?;
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, user),
        "mcp.token_issued",
        &grant.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

async fn issue_id_token(
    tx: &mut Tx<'_>,
    app: &App,
    project: &Project,
    client: Uuid,
    user: Uuid,
    request: &Requested,
) -> Result<String> {
    let (now, email, display_name, username): (i64, String, Option<String>, Option<String>) =
        sqlx::query_as(
            "SELECT floor(extract(epoch FROM clock_timestamp()))::bigint, email, display_name, username
             FROM project_users WHERE project_id=$1 AND id=$2 AND disabled_at IS NULL",
        )
        .bind(project.id)
        .bind(user)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(|| Error::bad("invalid_grant"))?;
    let expiry = now + signing_keys::TOKEN_LIFETIME;
    let mut claims = json!({
        "iss":project.origin()?,"sub":user,"aud":client,"iat":now,"exp":expiry,
    });
    if let Some(nonce) = &request.nonce {
        claims["nonce"] = json!(nonce);
    }
    if request.oidc_scopes.iter().any(|scope| scope == "email") {
        claims["email"] = json!(email);
        claims["email_verified"] = json!(false);
    }
    if request.oidc_scopes.iter().any(|scope| scope == "profile") {
        if let Some(username) = username {
            claims["preferred_username"] = json!(username);
        }
        if let Some(display_name) = display_name {
            claims["name"] = json!(display_name);
        }
    }
    signing_keys::ActiveSigner::load(tx, project.id)
        .await?
        .issue(tx, app, project.id, "JWT", claims, expiry)
        .await
}

struct AccessGrant<'a> {
    id: Uuid,
    client: Uuid,
    user: Uuid,
    resource: &'a ResourceTarget,
    scopes: &'a [String],
}

impl AccessGrant<'_> {
    async fn issue(
        &self,
        tx: &mut Tx<'_>,
        app: &App,
        project: &Project,
        renewal: Option<String>,
        id_token: Option<String>,
    ) -> Result<Response> {
        let scope = self.scopes.join(" ");
        let (access, expires_in) = if self.resource.access_token_format == "jwt" {
            self.issue_jwt(tx, app, project, &scope).await?
        } else {
            self.issue_opaque(tx, project.id).await?
        };
        let mut response = json!({"token_type":"Bearer","expires_in":expires_in,"access_token":access,"scope":scope});
        if let Some(renewal) = renewal {
            response["refresh_token"] = json!(renewal);
        }
        if let Some(id_token) = id_token {
            response["id_token"] = json!(id_token);
        }
        Ok((oidc::CREDENTIAL_RESPONSE_HEADERS, Json(response)).into_response())
    }

    async fn issue_jwt(
        &self,
        tx: &mut Tx<'_>,
        app: &App,
        project: &Project,
        scope: &str,
    ) -> Result<(String, i64)> {
        let (now, expiry, email): (i64, i64, Option<String>) = sqlx::query_as(
            "WITH issued AS (SELECT clock_timestamp() AS now)
             SELECT floor(extract(epoch FROM issued.now))::bigint,
               floor(extract(epoch FROM LEAST(issued.now+interval '5 minutes',f.expires_at)))::bigint,
               CASE WHEN $4 THEN u.email END
             FROM issued CROSS JOIN project_users u
             LEFT JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=($1,$2)
             WHERE u.project_id=$1 AND u.id=$3 AND u.disabled_at IS NULL",
        )
        .bind(project.id).bind(self.id).bind(self.user).bind(self.resource.jwt_include_email)
        .fetch_optional(&mut **tx).await?.ok_or_else(|| Error::bad("invalid_grant"))?;
        let expires_in = expiry - now;
        if expires_in <= 0 {
            return Err(Error::bad("invalid_grant"));
        }
        let mut claims = json!({
            "iss":project.origin()?,"aud":self.resource.uri,"sub":self.user,"client_id":self.client,
            "iat":now,"exp":expiry,"jti":Uuid::new_v4(),"scope":scope,
        });
        if let Some(email) = email {
            claims["email"] = json!(email);
            claims["email_verified"] = json!(false);
        }
        let signer = signing_keys::ActiveSigner::load(tx, project.id).await?;
        let access = signer
            .issue(tx, app, project.id, "at+jwt", claims, expiry)
            .await?;
        Ok((access, expires_in))
    }

    async fn issue_opaque(&self, tx: &mut Tx<'_>, project: Uuid) -> Result<(String, i64)> {
        let access = token();
        let expires_in: i64 = sqlx::query_scalar(
        "WITH issued AS (SELECT clock_timestamp() AS now),
        inserted AS (INSERT INTO mcp_tokens (project_id,digest,grant_id,scopes,expires_at)
            SELECT $1,$2,$3,$4,LEAST(issued.now+interval '5 minutes', f.expires_at)
            FROM issued LEFT JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=($1,$3)
            RETURNING expires_at)
        SELECT floor(extract(epoch FROM (inserted.expires_at-issued.now)))::bigint FROM inserted,issued",
    )
    .bind(project).bind(digest(&access)).bind(self.id).bind(self.scopes).fetch_one(&mut **tx).await?;
        if expires_in <= 0 {
            return Err(Error::bad("invalid_grant"));
        }
        Ok((access, expires_in))
    }
}

#[derive(Deserialize)]
struct Introspection {
    token: String,
}

#[derive(sqlx::FromRow)]
struct LiveToken {
    user_id: Uuid,
    client_id: Uuid,
    uri: String,
    exp: i64,
    issued: Vec<String>,
    approved: Vec<String>,
}

async fn introspect(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    form: std::result::Result<Form<Introspection>, axum::extract::rejection::FormRejection>,
) -> Result<Response> {
    let Form(input) = form.map_err(|_| Error::bad("invalid_request"))?;
    if input.token.is_empty() {
        return Err(Error::bad("invalid_request"));
    }
    let Some((resource, secret)) = oidc::client_credential(&headers)
        .filter(|_| headers.get_all(header::AUTHORIZATION).iter().count() == 1)
    else {
        return Ok(oidc::invalid_client());
    };
    let mut tx = project::active(&app, &project).await?;
    let Some(enabled) = resource_credential(&mut tx, project.id, resource, &secret, false).await?
    else {
        return Ok(oidc::invalid_client());
    };
    let inactive = || Json(json!({"active":false})).into_response();
    if !enabled || input.token.len() != 43 || !oidc::pkce(&input.token) {
        return Ok(inactive());
    }
    let row:Option<LiveToken>=sqlx::query_as("SELECT g.user_id,g.client_id,r.uri,
        floor(extract(epoch FROM t.expires_at))::bigint AS exp,t.scopes AS issued,g.scopes AS approved
        FROM mcp_tokens t JOIN mcp_grants g ON (t.project_id,t.grant_id)=(g.project_id,g.id)
        JOIN api_resources r ON (g.project_id,g.resource_id)=(r.project_id,r.id)
        JOIN oauth_clients c ON (g.project_id,g.client_id)=(c.project_id,c.id)
        WHERE t.project_id=$1 AND t.digest=$2 AND g.resource_id=$3 AND c.enabled AND r.enabled AND t.expires_at>clock_timestamp()")
        .bind(project.id).bind(digest(&input.token)).bind(resource).fetch_optional(&mut *tx).await?;
    let Some(row) = row else {
        let pat = personal_tokens::introspect(&mut tx, &project, resource, &input.token).await?;
        tx.commit().await?;
        return Ok(pat.map_or_else(inactive, |value| Json(value).into_response()));
    };
    let current = eligible(
        &mut tx,
        project.id,
        row.client_id,
        resource,
        row.user_id,
        &row.issued,
    )
    .await?;
    let scopes = current
        .into_iter()
        .filter(|scope| row.approved.contains(scope))
        .collect::<Vec<_>>();
    if scopes.is_empty() {
        return Ok(inactive());
    }
    tx.commit().await?;
    Ok(Json(json!({"active":true,"iss":project.origin()?,"aud":row.uri,"sub":row.user_id,"scope":scopes.join(" "),
        "exp":row.exp,"client_id":row.client_id,"token_type":"Bearer"})).into_response())
}

async fn resource_credential(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
    secret: &str,
    opaque_only: bool,
) -> Result<Option<bool>> {
    #[derive(sqlx::FromRow)]
    struct ResourceCredential {
        #[sqlx(flatten)]
        secrets: secret_rotation::SecretDigests,
        enabled: bool,
    }
    let registered: Option<ResourceCredential> = sqlx::query_as(
        "SELECT secret_digest,
        CASE WHEN previous_secret_expires_at>clock_timestamp() THEN previous_secret_digest END AS previous_secret_digest,
        enabled FROM api_resources WHERE project_id=$1 AND id=$2
        AND (NOT $3 OR access_token_format='opaque')",
    )
    .bind(project).bind(resource).bind(opaque_only)
    .fetch_optional(&mut **tx).await?;
    Ok(registered
        .filter(|credential| credential.secrets.matches(secret))
        .map(|credential| credential.enabled))
}

#[derive(Deserialize)]
struct Revocation {
    token: String,
    client_id: Option<String>,
    client_secret: Option<String>,
}

async fn revoke(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    form: std::result::Result<Form<Revocation>, axum::extract::rejection::FormRejection>,
) -> Result<Response> {
    let Form(input) = form.map_err(|_| Error::bad("invalid_request"))?;
    if input.token.is_empty() {
        return Err(Error::bad("invalid_request"));
    }
    let Some((client, secret, method)) = oidc::endpoint_credential(
        &headers,
        input.client_id.as_deref(),
        input.client_secret.as_deref(),
    )?
    else {
        return Ok(oidc::invalid_client());
    };
    let mut read_tx = project::active(&app, &project).await?;
    let client_authenticated =
        oidc::authenticate_client(&mut read_tx, project.id, client, secret.as_deref(), method)
            .await?
            .is_some();
    let authenticated = if !client_authenticated
        && method == "client_secret_basic"
        && let Some(secret) = secret.as_deref()
    {
        resource_credential(&mut read_tx, project.id, client, secret, true).await? == Some(true)
    } else {
        client_authenticated
    };
    read_tx.commit().await?;
    if !authenticated {
        return Ok(oidc::invalid_client());
    }
    let mut tx = project::changing_session(&app, &project).await?;
    if oidc::authenticate_client(&mut tx, project.id, client, secret.as_deref(), method)
        .await?
        .is_none()
    {
        if method == "client_secret_basic"
            && let Some(secret) = secret.as_deref()
            && resource_credential(&mut tx, project.id, client, secret, true).await? == Some(true)
        {
            personal_tokens::revoke_opaque(&mut tx, project.id, client, &input.token).await?;
            tx.commit().await?;
            return Ok(StatusCode::OK.into_response());
        }
        return Ok(oidc::invalid_client());
    }
    sqlx::query("DELETE FROM access_tokens WHERE project_id=$1 AND client_id=$2 AND digest=$3")
        .bind(project.id)
        .bind(client)
        .bind(digest(&input.token))
        .execute(&mut *tx)
        .await?;
    revoke_resource_token(tx, project.id, client, &input.token).await
}

async fn revoke_resource_token(
    mut tx: Tx<'_>,
    project: Uuid,
    client: Uuid,
    token: &str,
) -> Result<Response> {
    if token.len() == 43 && !refresh::revoke(&mut tx, project, client, token).await? {
        let removed=sqlx::query("DELETE FROM mcp_tokens t USING mcp_grants g
            WHERE (t.project_id,t.grant_id)=(g.project_id,g.id) AND t.project_id=$1 AND t.digest=$2 AND g.client_id=$3")
            .bind(project).bind(digest(token)).bind(client).execute(&mut *tx).await?.rows_affected();
        if removed > 0 {
            audit(
                &mut tx,
                Some(project),
                AuditActor::System,
                "mcp.token_revoked",
                &client.to_string(),
            )
            .await?;
        }
    }
    tx.commit().await?;
    Ok(StatusCode::OK.into_response())
}

pub(crate) async fn member_connections(
    tx: &mut Tx<'_>,
    project: Uuid,
    user: Uuid,
) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('kind','resource','id',g.id,'client',c.name,'resource',r.name, 'uri',r.uri,'scopes',g.scopes,'offline_until',f.expires_at,
        'offline_status',CASE WHEN NOT g.offline_approved THEN NULL WHEN f.expires_at IS NOT NULL THEN 'active'
            WHEN EXISTS(SELECT 1 FROM mcp_codes code JOIN project_sessions s
                ON (s.project_id,s.user_id,s.digest)=(code.project_id,code.user_id,code.session_digest)
                WHERE (code.project_id,code.grant_id)=(g.project_id,g.id) AND code.expires_at>clock_timestamp()
                AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '7 days')
            THEN 'pending' ELSE 'ended' END)
        FROM mcp_grants g JOIN oauth_clients c ON (g.project_id,g.client_id)=(c.project_id,c.id)
        JOIN api_resources r ON (g.project_id,g.resource_id)=(r.project_id,r.id)
        LEFT JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=(g.project_id,g.id)
            AND f.expires_at>clock_timestamp()
        WHERE g.project_id=$1 AND g.user_id=$2 ORDER BY c.name,r.name,g.id")
        .bind(project).bind(user).fetch_all(&mut **tx).await?)
}

#[derive(Deserialize)]
struct Disconnect {
    id: Uuid,
    account_id: Uuid,
}

async fn disconnect(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Disconnect>,
) -> Result<StatusCode> {
    let mut tx = project::changing_session(&app, &project).await?;
    let user = project::require_recent_delivery_session(
        &mut tx,
        &headers,
        project.id,
        input.account_id,
        "mcp_account_changed",
    )
    .await?;
    if !disconnect_grant(&mut tx, project.id, input.id, None, Some(user), None).await? {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, user),
        "mcp.connection_revoked",
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn disconnect_grant(
    tx: &mut Tx<'_>,
    project: Uuid,
    grant: Uuid,
    resource: Option<Uuid>,
    user: Option<Uuid>,
    client: Option<Uuid>,
) -> Result<bool> {
    // Pending requests are browser-bound. Grant deletion cascades to issued credentials.
    let removed = sqlx::query(
        "DELETE FROM mcp_grants
        WHERE project_id=$1 AND id=$2 AND ($3::uuid IS NULL OR resource_id=$3)
        AND ($4::uuid IS NULL OR user_id=$4) AND ($5::uuid IS NULL OR client_id=$5)",
    )
    .bind(project)
    .bind(grant)
    .bind(resource)
    .bind(user)
    .bind(client)
    .execute(&mut **tx)
    .await?;
    Ok(removed.rows_affected() != 0)
}
