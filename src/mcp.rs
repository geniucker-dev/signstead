use crate::*;
use axum::{Extension, Form, extract::Query, routing::post};
use security::{digest, token};
use sqlx::types::Json as Stored;
use std::collections::BTreeSet;

pub(crate) mod admin;
mod refresh;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/project/mcp/consent", get(context).post(decide))
        .route("/api/project/mcp/switch-account", post(switch_account))
        .route("/api/project/mcp/connections", post(disconnect))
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
}

impl Requested {
    fn reply(&self, project: &Project, key: &str, value: &str) -> Result<Response> {
        oidc::authorization_redirect(&self.redirect_uri, Some(&self.state), project, key, value)
    }
}

pub(super) fn scopes(raw: &str) -> Option<Vec<String>> {
    let parsed: BTreeSet<_> = raw.split_ascii_whitespace().collect();
    if parsed.is_empty()
        || parsed.len() > 24
        || raw.len() > 2048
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
    user: Uuid,
    requested: &[String],
) -> Result<Vec<String>> {
    Ok(sqlx::query_scalar(
        "SELECT scope FROM mcp_eligible_scopes WHERE project_id=$1 AND client_id=$2
        AND user_id=$3 AND scope=ANY($4) ORDER BY scope COLLATE \"C\"",
    )
    .bind(project)
    .bind(client)
    .bind(user)
    .bind(requested)
    .fetch_all(&mut **tx)
    .await?)
}

// Call while holding the project write lock after removing a permission source.
// Narrow existing consent permanently so re-granting a scope requires fresh consent.
pub(crate) async fn narrow(tx: &mut Tx<'_>, project: Uuid) -> Result<()> {
    sqlx::query(
        "UPDATE mcp_grants g SET scopes=ARRAY(SELECT e.scope FROM mcp_eligible_scopes e
        WHERE (e.project_id,e.client_id,e.user_id)=(g.project_id,g.client_id,g.user_id)
        AND e.scope=ANY(g.scopes) ORDER BY e.scope COLLATE \"C\") WHERE g.project_id=$1",
    )
    .bind(project)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM mcp_grants WHERE project_id=$1 AND cardinality(scopes)=0")
        .bind(project)
        .execute(&mut **tx)
        .await?;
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
        "DELETE FROM mcp_requests q USING mcp_clients c
        WHERE (q.project_id,q.client_id)=(c.project_id,c.id)
          AND c.project_id=$1 AND c.resource_id=$2 AND ($3::uuid IS NULL OR c.id=$3)
          AND EXISTS (
              SELECT FROM jsonb_array_elements_text(q.request->'scopes') AS requested(scope)
              WHERE NOT EXISTS (
                  SELECT FROM mcp_client_scopes s
                  WHERE (s.project_id,s.client_id,s.scope)=(q.project_id,q.client_id,requested.scope)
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

pub(crate) async fn authorize(
    app: &App,
    project: &Project,
    mut tx: Tx<'_>,
    client: Uuid,
    redirect: &str,
    fields: serde_json::Map<String, Value>,
) -> Result<Response> {
    let field = |key| fields.get(key).and_then(Value::as_str);
    let state = field("state");
    let reply = |error| oidc::authorization_redirect(redirect, state, project, "error", error);
    let row: Option<(Uuid, String, bool, bool)> = sqlx::query_as(
        "SELECT r.id,r.uri,c.enabled AND a.enabled,c.allow_offline FROM mcp_clients c
        JOIN mcp_resources r ON (r.project_id,r.id)=(c.project_id,c.resource_id)
        JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        WHERE c.project_id=$1 AND c.id=$2",
    )
    .bind(project.id)
    .bind(client)
    .fetch_optional(&mut *tx)
    .await?;
    let (resource_id, uri, enabled, allow_offline) = row.ok_or_else(Error::internal)?;
    if !enabled {
        return reply("unauthorized_client");
    }
    if field("response_type") != Some("code") {
        return reply("unsupported_response_type");
    }
    if field("resource") != Some(uri.as_str()) {
        return reply("invalid_target");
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
        || !matches!(field("prompt"), None | Some("consent" | "none"))
        || [
            "request",
            "request_uri",
            "nonce",
            "id_token_hint",
            "max_age",
            "claims",
        ]
        .iter()
        .any(|k| fields.contains_key(*k))
    {
        return reply("invalid_request");
    }
    let Some(raw_scope) = field("scope").filter(|scope| scope.len() <= 2048) else {
        return reply("invalid_scope");
    };
    let offline_requested = raw_scope
        .split_ascii_whitespace()
        .any(|scope| scope == "offline_access");
    if offline_requested && !allow_offline {
        return reply("invalid_scope");
    }
    let operations = raw_scope
        .split_ascii_whitespace()
        .filter(|scope| *scope != "offline_access")
        .collect::<Vec<_>>()
        .join(" ");
    let Some(scopes) = scopes(&operations) else {
        return reply("invalid_scope");
    };
    let permitted: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp_client_scopes WHERE project_id=$1
        AND client_id=$2 AND resource_id=$3 AND scope=ANY($4)",
    )
    .bind(project.id)
    .bind(client)
    .bind(resource_id)
    .bind(&scopes)
    .fetch_one(&mut *tx)
    .await?;
    if permitted as usize != scopes.len() {
        return reply("invalid_scope");
    }
    if field("prompt") == Some("none") {
        return reply("consent_required");
    }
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
    };
    sqlx::query("INSERT INTO mcp_requests (project_id,digest,browser_digest,client_id,request) VALUES ($1,$2,$3,$4,$5)")
        .bind(project.id).bind(digest(&id)).bind(digest(&browser)).bind(client).bind(Stored(request))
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
    let row: RequestRow=sqlx::query_as("SELECT q.client_id,c.resource_id,c.name AS client_name,a.name AS resource_name,
        c.client_type='native_public' AS native,r.uri,c.enabled AND a.enabled AS enabled,c.allow_offline,q.request
        FROM mcp_requests q JOIN mcp_clients c ON (c.project_id,c.id)=(q.project_id,q.client_id)
        JOIN mcp_resources r ON (r.project_id,r.id)=(c.project_id,c.resource_id)
        JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        WHERE q.project_id=$1 AND q.digest=$2 AND q.browser_digest=$3 AND q.expires_at>clock_timestamp()
        FOR UPDATE OF q").bind(project).bind(digest(id)).bind(digest(&proof)).fetch_optional(&mut **tx).await?.ok_or_else(invalid)?;
    if row.uri != row.request.0.resource
        || !redirect_uris::matches(
            tx,
            redirect_uris::Kind::ResourceClient,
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
    let mut response = json!({"status":"login","client":row.client_name,"resource":row.resource_name,
        "uri":row.uri,"callback":row.request.0.redirect_uri,"project":project.name,"offline":row.allow_offline && row.request.0.offline_requested});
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
            || eligible(&mut tx, project.id, row.client_id, user, &request.scopes).await?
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
    project: &Project,
    mut tx: Tx<'_>,
    client: Uuid,
    secret: Option<&str>,
    method: &str,
    input: &oidc::Exchange,
) -> Result<Response> {
    #[derive(sqlx::FromRow)]
    struct ClientCredential {
        #[sqlx(flatten)]
        secrets: secret_rotation::SecretDigests,
        resource_id: Uuid,
        uri: String,
        enabled: bool,
        allow_offline: bool,
    }
    let Some(ClientCredential { secrets, resource_id, uri, enabled, allow_offline }) =
        sqlx::query_as(
            "SELECT c.secret_digest,
        CASE WHEN c.previous_secret_expires_at>clock_timestamp() THEN c.previous_secret_digest END AS previous_secret_digest,
        r.id AS resource_id,r.uri,c.enabled AND a.enabled AS enabled,c.allow_offline FROM mcp_clients c
        JOIN mcp_resources r ON (c.project_id,c.resource_id)=(r.project_id,r.id)
        JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        WHERE c.project_id=$1 AND c.id=$2 AND c.token_auth_method=$3",
        )
        .bind(project.id)
        .bind(client)
        .bind(method)
        .fetch_optional(&mut *tx)
        .await?
    else {
        return Ok(oidc::invalid_client());
    };
    if !secrets.authenticates(secret) {
        return Ok(oidc::invalid_client());
    }
    if !matches!(
        input.grant_type.as_str(),
        "authorization_code" | "refresh_token"
    ) {
        return Err(Error::bad("unsupported_grant_type"));
    }
    if input.resource.as_deref() != Some(uri.as_str()) {
        return Err(Error::bad("invalid_target"));
    }
    let invalid = || Error::bad("invalid_grant");
    if !enabled {
        return Err(invalid());
    }
    if input.grant_type == "refresh_token" {
        if !allow_offline {
            return Err(invalid());
        }
        return refresh::rotate(tx, project.id, client, resource_id, input).await;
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
    let (grant,user,approved,offline_approved,Stored(request)): (Uuid,Uuid,Vec<String>,bool,Stored<Requested>)=sqlx::query_as(
        "SELECT g.id,g.user_id,g.scopes,g.offline_approved,c.request FROM mcp_codes c
        JOIN mcp_grants g ON (c.project_id,c.grant_id)=(g.project_id,g.id)
        JOIN project_sessions s ON (c.project_id,c.user_id,c.session_digest)=(s.project_id,s.user_id,s.digest)
        WHERE c.project_id=$1 AND c.digest=$2 AND g.client_id=$3 AND g.resource_id=$4
        AND c.expires_at>clock_timestamp() AND s.expires_at>clock_timestamp()
        AND s.last_seen>clock_timestamp()-interval '7 days' FOR UPDATE OF c")
        .bind(project.id).bind(&proof).bind(client).bind(resource_id)
        .fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
    if request.redirect_uri != redirect
        || !redirect_uris::matches(
            &mut tx,
            redirect_uris::Kind::ResourceClient,
            project.id,
            client,
            method == "none",
            redirect,
        )
        .await?
        || request.resource != uri
        || !security::equal(
            request.challenge.as_bytes(),
            security::encode(&digest(verifier)).as_bytes(),
        )
        || !request.scopes.iter().all(|scope| approved.contains(scope))
        || eligible(&mut tx, project.id, client, user, &request.scopes).await? != request.scopes
    {
        return Err(invalid());
    }
    sqlx::query("DELETE FROM mcp_codes WHERE project_id=$1 AND digest=$2")
        .bind(project.id)
        .bind(proof)
        .execute(&mut *tx)
        .await?;
    let renewal = if request.offline_requested && offline_approved && allow_offline {
        Some(refresh::start(&mut tx, project.id, grant).await?)
    } else {
        None
    };
    let response = issue_access(&mut tx, project.id, grant, &request.scopes, renewal).await?;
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

async fn issue_access(
    tx: &mut Tx<'_>,
    project: Uuid,
    grant: Uuid,
    scopes: &[String],
    renewal: Option<String>,
) -> Result<Response> {
    let access = token();
    let expires_in: i64 = sqlx::query_scalar(
        "WITH issued AS (SELECT clock_timestamp() AS now),
        inserted AS (INSERT INTO mcp_tokens (project_id,digest,grant_id,scopes,expires_at)
            SELECT $1,$2,$3,$4,LEAST(issued.now+interval '5 minutes', f.expires_at)
            FROM issued LEFT JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=($1,$3)
            RETURNING expires_at)
        SELECT floor(extract(epoch FROM (inserted.expires_at-issued.now)))::bigint FROM inserted,issued",
    )
    .bind(project).bind(digest(&access)).bind(grant).bind(scopes).fetch_one(&mut **tx).await?;
    if expires_in <= 0 {
        return Err(Error::bad("invalid_grant"));
    }
    let mut response = json!({"token_type":"Bearer","expires_in":expires_in,"access_token":access,"scope":scopes.join(" ")});
    if let Some(renewal) = renewal {
        response["refresh_token"] = json!(renewal);
    }
    Ok(Json(response).into_response())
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
    #[derive(sqlx::FromRow)]
    struct ResourceCredential {
        #[sqlx(flatten)]
        secrets: secret_rotation::SecretDigests,
        enabled: bool,
    }
    let registered: Option<ResourceCredential> = sqlx::query_as(
        "SELECT secret_digest,
        CASE WHEN previous_secret_expires_at>clock_timestamp() THEN previous_secret_digest END AS previous_secret_digest,
        a.enabled FROM mcp_resources r JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        WHERE r.project_id=$1 AND r.id=$2",
    )
    .bind(project.id)
    .bind(resource)
    .fetch_optional(&mut *tx)
    .await?;
    let Some(ResourceCredential { enabled, .. }) =
        registered.filter(|credential| credential.secrets.matches(&secret))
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
        JOIN mcp_resources r ON (g.project_id,g.resource_id)=(r.project_id,r.id)
        JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        JOIN mcp_clients c ON (g.project_id,g.client_id)=(c.project_id,c.id)
        WHERE t.project_id=$1 AND t.digest=$2 AND g.resource_id=$3 AND c.enabled AND a.enabled AND t.expires_at>clock_timestamp()")
        .bind(project.id).bind(digest(&input.token)).bind(resource).fetch_optional(&mut *tx).await?;
    let Some(row) = row else {
        return Ok(inactive());
    };
    let current = eligible(&mut tx, project.id, row.client_id, row.user_id, &row.issued).await?;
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
    let mut tx = project::changing_session(&app, &project).await?;
    for (table, website) in [("clients", true), ("mcp_clients", false)] {
        let expected: Option<secret_rotation::SecretDigests> = sqlx::query_as(&format!(
            "SELECT secret_digest,CASE WHEN previous_secret_expires_at>clock_timestamp()
             THEN previous_secret_digest END AS previous_secret_digest
             FROM {table} WHERE project_id=$1 AND id=$2 AND token_auth_method=$3",
        ))
        .bind(project.id)
        .bind(client)
        .bind(method)
        .fetch_optional(&mut *tx)
        .await?;
        if let Some(expected) = expected {
            if !expected.authenticates(secret.as_deref()) {
                return Ok(oidc::invalid_client());
            }
            if website {
                sqlx::query(
                    "DELETE FROM access_tokens WHERE project_id=$1 AND client_id=$2 AND digest=$3",
                )
                .bind(project.id)
                .bind(client)
                .bind(digest(&input.token))
                .execute(&mut *tx)
                .await?;
                tx.commit().await?;
                return Ok(StatusCode::OK.into_response());
            }
            return revoke_resource_token(tx, project.id, client, &input.token).await;
        }
    }
    Ok(oidc::invalid_client())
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
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('kind','resource','id',g.id,'client',c.name,'resource',a.name, 'uri',r.uri,'scopes',g.scopes,'offline_until',f.expires_at,
        'offline_status',CASE WHEN NOT g.offline_approved THEN NULL WHEN f.expires_at IS NOT NULL THEN 'active'
            WHEN EXISTS(SELECT 1 FROM mcp_codes code JOIN project_sessions s
                ON (s.project_id,s.user_id,s.digest)=(code.project_id,code.user_id,code.session_digest)
                WHERE (code.project_id,code.grant_id)=(g.project_id,g.id) AND code.expires_at>clock_timestamp()
                AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '7 days')
            THEN 'pending' ELSE 'ended' END)
        FROM mcp_grants g JOIN mcp_clients c ON (g.project_id,g.client_id)=(c.project_id,c.id)
        JOIN mcp_resources r ON (g.project_id,g.resource_id)=(r.project_id,r.id)
        JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        LEFT JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=(g.project_id,g.id)
            AND f.expires_at>clock_timestamp()
        WHERE g.project_id=$1 AND g.user_id=$2 ORDER BY c.name,a.name,g.id")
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
    let (user, _) = project::session(&mut tx, &headers, project.id)
        .await?
        .ok_or_else(Error::unauthorized)?;
    if user != input.account_id {
        return Err(Error::conflict("mcp_account_changed"));
    }
    project::require_recent(&mut tx, &headers, project.id).await?;
    if !disconnect_grant(&mut tx, project.id, input.id, None, Some(user)).await? {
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
) -> Result<bool> {
    // Pending requests are browser-bound. Grant deletion cascades to issued credentials.
    let removed = sqlx::query(
        "DELETE FROM mcp_grants
        WHERE project_id=$1 AND id=$2 AND ($3::uuid IS NULL OR resource_id=$3)
        AND ($4::uuid IS NULL OR user_id=$4)",
    )
    .bind(project)
    .bind(grant)
    .bind(resource)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    Ok(removed.rows_affected() != 0)
}
