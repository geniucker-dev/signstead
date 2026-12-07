use crate::*;
use axum::{
    Extension,
    extract::Request,
    routing::{get, post},
};
use security::{digest, token};

pub const COOKIE: &str = "__Host-signstead-project";
const PROBE: &str = "/.well-known/signstead-domain-verify";

pub fn router() -> Router<App> {
    Router::new()
        .route(PROBE, get(probe))
        .route("/api/project/csrf", get(context))
        .route("/api/project/invite", post(preview))
        .route("/api/project/invite/accept", post(accept))
        .route("/api/project/login", post(login))
        .route("/api/project/logout", post(logout))
        .route("/api/project/account", get(account))
        .merge(applications::member_router())
        .merge(mcp::personal_tokens::member_router())
        .route("/api/project/profile", post(project_profile::update))
}

pub async fn boundary(State(app): State<App>, mut req: Request, next: Next) -> Result<Response> {
    let host = authority(&req).ok_or_else(Error::missing)?;
    let host = host.as_ref();
    if host == app.0.admin {
        return Err(Error::missing());
    }
    let project =
        sqlx::query_as::<_, Project>(&format!("{} WHERE host=$1", crate::console::PROJECTS))
            .bind(host)
            .fetch_optional(&app.0.db)
            .await?
            .ok_or_else(Error::missing)?;
    if req.uri().path() == PROBE {
        if !matches!(project.state.as_str(), "draft" | "suspended")
            || !project.domain_live
            || !project.domain_verified
            || project.probe.is_empty()
            || (!project.domain_external && !app.0.reserved.contains(host))
        {
            return Err(Error::missing());
        }
    } else if project.state != "active" {
        return Err(Error::missing());
    }
    use axum::http::Method;
    let path = req.uri().path();
    let cors_methods = match path {
        "/.well-known/oauth-authorization-server"
        | "/.well-known/openid-configuration"
        | "/oauth/jwks" => Some("GET, OPTIONS"),
        "/oauth/userinfo" => Some("GET, POST, OPTIONS"),
        "/oauth/register" | "/oauth/token" | "/oauth/revoke" => Some("POST, OPTIONS"),
        _ => None,
    };
    let protocol_options = req.method() == Method::OPTIONS
        && (path.starts_with("/.well-known/") || path.starts_with("/oauth/"));
    let protocol_post = req.method() == Method::POST
        && matches!(
            path,
            "/oauth/token"
                | "/oauth/userinfo"
                | "/oauth/introspect"
                | "/oauth/revoke"
                | "/oauth/register"
        );
    if security::requires_browser_guard(req.method()) && !protocol_options && !protocol_post {
        security::guard(req.headers(), project.origin()?)?;
    }
    if let (true, Some(methods)) = (protocol_options, cors_methods) {
        return Ok((
            [
                (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*"),
                (header::ACCESS_CONTROL_ALLOW_METHODS, methods),
                (
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    "authorization, content-type, mcp-protocol-version",
                ),
            ],
            StatusCode::NO_CONTENT,
        )
            .into_response());
    }
    req.extensions_mut().insert(project);
    let mut response = next.run(req).await;
    if cors_methods.is_some() {
        response.headers_mut().insert(
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            axum::http::HeaderValue::from_static("*"),
        );
    }
    Ok(response)
}

async fn probe(Extension(project): Extension<Project>) -> String {
    project.probe
}

async fn context(Extension(project): Extension<Project>, headers: HeaderMap) -> Response {
    let value = security::cookie(&headers, "__Host-signstead-csrf")
        .filter(|v| v.len() == 43)
        .unwrap_or_else(token);
    (
        [(
            header::SET_COOKIE,
            security::set_cookie("__Host-signstead-csrf", &value, 86400),
        )],
        Json(json!({"csrf":value,"project":project.name})),
    )
        .into_response()
}

// Concurrent requests can share a project snapshot while excluding revocation and retirement.
pub async fn active(app: &App, project: &Project) -> Result<Tx<'static>> {
    lock_active(app, project, "FOR SHARE").await
}

// Replacing or deleting a session cascades to its outstanding codes and tokens.
// Take the exclusive project lock before touching them, in the same order as revocation.
pub(crate) async fn changing_session(app: &App, project: &Project) -> Result<Tx<'static>> {
    lock_active(app, project, "FOR UPDATE").await
}

async fn lock_active(app: &App, project: &Project, lock: &'static str) -> Result<Tx<'static>> {
    let mut tx = app.0.db.begin().await?;
    require_active(&mut tx, project, lock).await?;
    Ok(tx)
}

pub(crate) async fn require_active(
    tx: &mut Tx<'_>,
    project: &Project,
    lock: &'static str,
) -> Result<()> {
    let query = format!(
        "SELECT id FROM projects WHERE id=$1 AND host=$2 AND issuer=$3 AND state='active' {lock}"
    );
    sqlx::query_scalar::<_, Uuid>(&query)
        .bind(project.id)
        .bind(&project.host)
        .bind(project.origin()?)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(Error::missing)?;
    Ok(())
}

#[derive(Deserialize)]
struct Invitation {
    token: String,
}
#[derive(Deserialize)]
struct Acceptance {
    token: String,
    password: String,
    #[serde(default)]
    existing: bool,
}

type MemberCredential = (Uuid, String, bool, String);
#[derive(Deserialize)]
struct Login {
    #[serde(flatten)]
    credentials: Credentials,
    website_transaction: Option<String>,
    next: Option<String>,
}
const MEMBER_CREDENTIAL: &str =
    "SELECT id,password_hash,disabled_at IS NOT NULL,passkeys_valid_after::text
    FROM project_users WHERE project_id=$1 AND email=$2";
pub(crate) const OPEN_INVITE: &str =
    "i.consumed_at IS NULL AND i.revoked_at IS NULL AND NOT i.replaced
    AND i.expires_at>clock_timestamp()";

const VALID_INVITER: &str = "(
    i.purpose IN ('bootstrap','emergency') AND EXISTS (
        SELECT FROM console_users c WHERE c.id=i.issuer_instance_id AND c.disabled_at IS NULL)
    OR i.purpose IN ('member','coadmin') AND EXISTS (
        SELECT FROM project_users a WHERE (a.project_id,a.id)=(i.project_id,i.issuer_project_user_id)
        AND a.role='admin' AND a.disabled_at IS NULL))";

// Instance revocation takes the exclusive authority lock before touching project links.
pub(crate) async fn authority_transaction(
    app: &App,
    project: &Project,
    lock: &'static str,
) -> Result<Tx<'static>> {
    let mut tx = app.0.db.begin().await?;
    console::authority_lock(&mut tx, false).await?;
    require_active(&mut tx, project, lock).await?;
    Ok(tx)
}

fn invalid_invite() -> Error {
    Error::bad("invalid_invite")
}

async fn preview(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    Json(input): Json<Invitation>,
) -> Result<Json<Value>> {
    let mut tx = authority_transaction(&app, &project, "FOR SHARE").await?;
    let (email, groups, existing, role): (String, Vec<String>, bool, String) = sqlx::query_as(&format!(
        "SELECT i.email, ARRAY(
            SELECT g.name FROM invite_groups ig JOIN project_groups g
              ON (g.project_id,g.id)=(ig.project_id,ig.group_id)
            WHERE ig.project_id=i.project_id AND ig.invite_digest=i.digest ORDER BY lower(g.name)),
            u.id IS NOT NULL,i.role
         FROM invites i LEFT JOIN project_users u ON (u.project_id,u.email)=(i.project_id,i.email)
         WHERE i.project_id=$1 AND i.digest=$2 AND {OPEN_INVITE} AND {VALID_INVITER} AND u.disabled_at IS NULL"
    ))
    .bind(project.id)
    .bind(digest(&input.token))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid_invite)?;
    tx.commit().await?;
    Ok(Json(
        json!({"email":email,"groups":groups,"existing":existing,"role":role}),
    ))
}

async fn accept(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Acceptance>,
) -> Result<Response> {
    let proof = digest(&input.token);
    let email: String = sqlx::query_scalar(&format!(
        "SELECT i.email FROM invites i WHERE i.project_id=$1 AND i.digest=$2 AND {OPEN_INVITE} AND {VALID_INVITER}"
    ))
    .bind(project.id)
    .bind(&proof)
    .fetch_optional(&app.0.db)
    .await?
    .ok_or_else(invalid_invite)?;
    app.limit(Some(project.id), "member.invite.accept", &email)?;
    let member: Option<MemberCredential> = sqlx::query_as(MEMBER_CREDENTIAL)
        .bind(project.id)
        .bind(&email)
        .fetch_optional(&app.0.db)
        .await?;
    let new_hash = match &member {
        Some((_, hash, false, _)) if input.existing => {
            if !password(&app, input.password, Some(hash.clone())).await? {
                return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
            }
            None
        }
        None if !input.existing => Some(new_password(&app, input.password).await?),
        _ => return Err(invalid_invite()),
    };
    let mut tx = authority_transaction(&app, &project, "FOR UPDATE").await?;
    let current: Option<MemberCredential> = sqlx::query_as(MEMBER_CREDENTIAL)
        .bind(project.id)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?;
    if current != member {
        return Err(invalid_invite());
    }
    let role: String = sqlx::query_scalar(&format!(
        "UPDATE invites i SET consumed_at=clock_timestamp()
        WHERE i.project_id=$1 AND i.digest=$2 AND {OPEN_INVITE} AND {VALID_INVITER} RETURNING i.role"
    ))
    .bind(project.id)
    .bind(&proof)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid_invite)?;
    if role == "admin" {
        member_management::revoke_bootstrap(&mut tx, project.id).await?;
    }
    let id = if let Some(hash) = new_hash {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO project_users (project_id,id,email,password_hash,role) VALUES ($1,$2,$3,$4,$5)",
        )
        .bind(project.id)
        .bind(id)
        .bind(email)
        .bind(hash)
        .bind(&role)
        .execute(&mut *tx)
        .await?;
        id
    } else {
        let id = member.ok_or_else(invalid_invite)?.0;
        if role == "admin" {
            let promoted = sqlx::query(
                "UPDATE project_users SET role='admin'
                WHERE project_id=$1 AND id=$2 AND role='member'",
            )
            .bind(project.id)
            .bind(id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if promoted == 1 {
                revoke_sessions(&mut tx, project.id, id).await?;
                passkeys::invalidate(&mut tx, Some(project.id), id, false).await?;
                sqlx::query("DELETE FROM project_recoveries WHERE project_id=$1 AND user_id=$2")
                    .bind(project.id)
                    .bind(id)
                    .execute(&mut *tx)
                    .await?;
                audit(
                    &mut tx,
                    Some(project.id),
                    AuditActor::project(project.id, id),
                    "member.promoted",
                    &id.to_string(),
                )
                .await?;
            }
        }
        id
    };
    let groups: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO group_members (project_id,group_id,user_id)
         SELECT project_id,group_id,$3 FROM invite_groups WHERE project_id=$1 AND invite_digest=$2
         ON CONFLICT DO NOTHING RETURNING group_id",
    )
    .bind(project.id)
    .bind(proof)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    for group in groups {
        audit(
            &mut tx,
            Some(project.id),
            AuditActor::project(project.id, id),
            "group.invite_membership_added",
            &format!("{group}/{id}"),
        )
        .await?;
    }
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, id),
        "member.accepted",
        &id.to_string(),
    )
    .await?;
    issue(tx, &headers, project.id, id).await
}

async fn login(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Login>,
) -> Result<Response> {
    let email = security::email(&input.credentials.email)?;
    app.limit(Some(project.id), "project.login", &email)?;
    let row: Option<MemberCredential> = sqlx::query_as(MEMBER_CREDENTIAL)
        .bind(project.id)
        .bind(&email)
        .fetch_optional(&app.0.db)
        .await?;
    let enabled = row.as_ref().filter(|(_, _, disabled, _)| !disabled);
    if !password(
        &app,
        input.credentials.password,
        enabled.map(|(_, hash, _, _)| hash.clone()),
    )
    .await?
    {
        return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    let (id, _, _, _) = enabled.ok_or_else(Error::unauthorized)?;
    let id = *id;
    let mut tx = changing_session(&app, &project).await?;
    let current: Option<MemberCredential> = sqlx::query_as(MEMBER_CREDENTIAL)
        .bind(project.id)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?;
    if current != row {
        return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, id),
        "member.login",
        &id.to_string(),
    )
    .await?;
    let destination =
        if input.next.as_deref() == Some("/admin") && input.website_transaction.is_none() {
            let admin: bool = sqlx::query_scalar(
                "SELECT role='admin' FROM project_users WHERE project_id=$1 AND id=$2",
            )
            .bind(project.id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
            Some(if admin { "/admin" } else { "/account" })
        } else {
            None
        };
    issue_with_destination(
        tx,
        &headers,
        project.id,
        id,
        input.website_transaction.as_deref(),
        destination,
    )
    .await
}

pub(crate) async fn revoke_sessions(tx: &mut Tx<'_>, project: Uuid, user: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM project_sessions WHERE project_id=$1 AND user_id=$2")
        .bind(project)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn clear(tx: &mut Tx<'_>, headers: &HeaderMap, project: Uuid) -> Result<()> {
    if let Some(value) = security::cookie(headers, COOKIE) {
        sqlx::query("DELETE FROM project_sessions WHERE project_id=$1 AND digest=$2")
            .bind(project)
            .bind(digest(&value))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
pub(crate) async fn issue(
    tx: Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    id: Uuid,
) -> Result<Response> {
    issue_login(tx, headers, project, id, None).await
}

pub(crate) async fn issue_login(
    tx: Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    id: Uuid,
    website_transaction: Option<&str>,
) -> Result<Response> {
    issue_with_destination(tx, headers, project, id, website_transaction, None).await
}

async fn issue_with_destination(
    mut tx: Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    id: Uuid,
    website_transaction: Option<&str>,
    destination: Option<&str>,
) -> Result<Response> {
    clear(&mut tx, headers, project).await?;
    let value = token();
    let session = digest(&value);
    let inserted = sqlx::query("INSERT INTO project_sessions (project_id,digest,user_id)
        SELECT $1,$2,u.id FROM project_users u WHERE u.project_id=$1 AND u.id=$3 AND u.disabled_at IS NULL")
        .bind(project)
        .bind(&session)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    if inserted.rows_affected() == 0 {
        return Err(Error::unauthorized());
    }
    let website_transaction =
        website_transaction.filter(|value| value.len() == 43 && oidc::pkce(value));
    if let Some(transaction) = website_transaction {
        oidc::bind_pending_member(&mut tx, project, headers, transaction, id).await?;
    }
    tx.commit().await?;
    let body = match website_transaction {
        Some(transaction) => {
            Json(json!({"review":security::authorization_review(transaction, &session)}))
                .into_response()
        }
        None if let Some(location) = destination => {
            Json(json!({"location":location})).into_response()
        }
        None => StatusCode::NO_CONTENT.into_response(),
    };
    Ok((
        [(
            header::SET_COOKIE,
            security::set_cookie(COOKIE, &value, 2592000),
        )],
        body,
    )
        .into_response())
}
async fn logout(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
) -> Result<Response> {
    let mut tx = changing_session(&app, &project).await?;
    clear(&mut tx, &headers, project.id).await?;
    tx.commit().await?;
    Ok(security::signed_out(COOKIE))
}
pub(crate) const SESSION_VALID: &str = "s.digest=$1 AND s.project_id=$2
    AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '7 days'
    AND (s.project_id,s.user_id)=(u.project_id,u.id) AND u.disabled_at IS NULL";
pub(crate) const SESSION_TOUCH_DUE: &str = "s.last_seen<clock_timestamp()-interval '60 seconds'";

pub async fn session(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
) -> Result<Option<(Uuid, Vec<u8>)>> {
    let Some(value) = security::cookie(headers, COOKIE) else {
        return Ok(None);
    };
    let proof = digest(&value);
    let found: Option<(Uuid, bool)> = sqlx::query_as(&format!(
        "SELECT s.user_id,{SESSION_TOUCH_DUE}
         FROM project_sessions s,project_users u WHERE {SESSION_VALID}"
    ))
    .bind(&proof)
    .bind(project)
    .fetch_optional(&mut **tx)
    .await?;
    let Some((user, touch_due)) = found else {
        return Ok(None);
    };
    if touch_due {
        touch_session(tx, project, &proof).await?;
    }
    Ok(Some((user, proof)))
}

pub(crate) async fn touch_session(tx: &mut Tx<'_>, project: Uuid, proof: &[u8]) -> Result<()> {
    sqlx::query(&format!(
        "UPDATE project_sessions AS s SET last_seen=clock_timestamp()
         FROM project_users u WHERE {SESSION_VALID} AND {SESSION_TOUCH_DUE}",
    ))
    .bind(proof)
    .bind(project)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
pub(crate) async fn require_recent(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
) -> Result<()> {
    let proof = security::cookie(headers, COOKIE).ok_or_else(Error::unauthorized)?;
    let recent: bool = sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM project_sessions s
        WHERE s.project_id=$1 AND s.digest=$2 AND s.authenticated_at>clock_timestamp()-interval '10 minutes')")
        .bind(project).bind(digest(&proof)).fetch_one(&mut **tx).await?;
    if !recent {
        return Err(Error::bad("recent_login_required"));
    }
    Ok(())
}

pub(crate) async fn require_recent_delivery_session(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    account: Uuid,
    account_changed: &'static str,
) -> Result<Uuid> {
    let (user, proof) = session(tx, headers, project)
        .await?
        .ok_or_else(Error::unauthorized)?;
    if user != account {
        return Err(Error::conflict(account_changed));
    }
    let (session_id, recent): (Uuid, bool) = sqlx::query_as(
        "SELECT id,authenticated_at>clock_timestamp()-interval '10 minutes'
         FROM project_sessions WHERE project_id=$1 AND digest=$2",
    )
    .bind(project)
    .bind(proof)
    .fetch_one(&mut **tx)
    .await?;
    security::require_delivery_session(headers, session_id)?;
    if !recent {
        return Err(Error::bad("recent_login_required"));
    }
    Ok(user)
}

async fn account(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let rp = project.host.as_deref().ok_or_else(Error::missing)?;
    let mut tx = active(&app, &project).await?;
    let (id, session) = session(&mut tx, &headers, project.id)
        .await?
        .ok_or_else(Error::unauthorized)?;
    let (email, role, session_id): (String, String, Uuid) = sqlx::query_as(
        "SELECT u.email,u.role,s.id FROM project_users u JOIN project_sessions s
        ON (u.project_id,u.id)=(s.project_id,s.user_id) WHERE s.project_id=$1 AND s.digest=$2",
    )
    .bind(project.id)
    .bind(session)
    .fetch_one(&mut *tx)
    .await?;
    let apps = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',id,'name',name,'kind',kind,'launch_url',launch_url,'login_uri',launch_url)
        FROM (
            SELECT a.id,a.name,a.launch_url,'website' AS kind FROM oauth_clients a
            WHERE a.project_id=$1 AND a.oidc_enabled AND a.enabled AND a.launch_url IS NOT NULL
              AND EXISTS (SELECT FROM website_access_sources w
                  WHERE (w.project_id,w.client_id,w.user_id)=(a.project_id,a.id,$2))
            UNION ALL
            SELECT r.id,r.name,r.launch_url,'resource' FROM api_resources r
            WHERE r.project_id=$1 AND r.enabled AND r.launch_url IS NOT NULL
              AND EXISTS (SELECT FROM mcp_user_scope_sources s
                  WHERE (s.project_id,s.resource_id,s.user_id)=(r.project_id,r.id,$2))
        ) apps ORDER BY name,id,kind",
    )
    .bind(project.id)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let profile = project_profile::read(&mut tx, project.id, id).await?;
    let mut connections = mcp::member_connections(&mut tx, project.id, id).await?;
    connections
        .extend(applications::website_connections(&mut tx, project.id, Some(id), None).await?);
    let personal_token_resources =
        mcp::personal_tokens::member_resources(&mut tx, project.id, id).await?;
    let personal_tokens = mcp::personal_tokens::member_tokens(&mut tx, project.id, id).await?;
    let has_passkeys = passkeys::has_keys(&mut tx, Some(project.id), rp, id).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":id,"has_passkeys":has_passkeys,"email":email,"role":role,"project":project.name,"current_session_id":session_id,"profile":profile,"apps":apps,"connections":connections,
            "personal_token_resources":personal_token_resources,"personal_tokens":personal_tokens}),
    ))
}
