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
    if req.method() == axum::http::Method::POST
        && !matches!(
            req.uri().path(),
            "/oauth/token" | "/oauth/userinfo" | "/oauth/introspect" | "/oauth/revoke"
        )
    {
        security::guard(req.headers(), project.origin()?)?;
    }
    req.extensions_mut().insert(project);
    Ok(next.run(req).await)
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
}
const MEMBER_CREDENTIAL: &str =
    "SELECT id,password_hash,disabled_at IS NOT NULL,passkeys_valid_after::text
    FROM project_users WHERE project_id=$1 AND email=$2";
const OPEN_INVITE: &str = "i.consumed_at IS NULL AND i.revoked_at IS NULL AND NOT i.replaced
    AND i.expires_at>clock_timestamp()";

fn invalid_invite() -> Error {
    Error::bad("invalid_invite")
}

async fn preview(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    Json(input): Json<Invitation>,
) -> Result<Json<Value>> {
    let mut tx = active(&app, &project).await?;
    let (email, groups, existing): (String, Vec<String>, bool) = sqlx::query_as(&format!(
        "SELECT i.email, ARRAY(
            SELECT g.name FROM invite_groups ig JOIN project_groups g
              ON (g.project_id,g.id)=(ig.project_id,ig.group_id)
            WHERE ig.project_id=i.project_id AND ig.invite_digest=i.digest ORDER BY lower(g.name)),
            u.id IS NOT NULL
         FROM invites i LEFT JOIN project_users u ON (u.project_id,u.email)=(i.project_id,i.email)
         WHERE i.project_id=$1 AND i.digest=$2 AND {OPEN_INVITE} AND u.disabled_at IS NULL"
    ))
    .bind(project.id)
    .bind(digest(&input.token))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid_invite)?;
    tx.commit().await?;
    Ok(Json(
        json!({"email":email,"groups":groups,"existing":existing}),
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
        "SELECT i.email FROM invites i WHERE i.project_id=$1 AND i.digest=$2 AND {OPEN_INVITE}"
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
    let mut tx = changing_session(&app, &project).await?;
    let current: Option<MemberCredential> = sqlx::query_as(MEMBER_CREDENTIAL)
        .bind(project.id)
        .bind(&email)
        .fetch_optional(&mut *tx)
        .await?;
    if current != member {
        return Err(invalid_invite());
    }
    let consumed = sqlx::query(&format!(
        "UPDATE invites i SET consumed_at=clock_timestamp()
        WHERE i.project_id=$1 AND i.digest=$2 AND {OPEN_INVITE}"
    ))
    .bind(project.id)
    .bind(&proof)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if consumed == 0 {
        return Err(invalid_invite());
    }
    let id = if let Some(hash) = new_hash {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO project_users (project_id,id,email,password_hash) VALUES ($1,$2,$3,$4)",
        )
        .bind(project.id)
        .bind(id)
        .bind(email)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
        id
    } else {
        member.ok_or_else(invalid_invite)?.0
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
            Some(id),
            "group.invite_membership_added",
            &format!("{group}/{id}"),
        )
        .await?;
    }
    audit(
        &mut tx,
        Some(project.id),
        Some(id),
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
        Some(id),
        "member.login",
        &id.to_string(),
    )
    .await?;
    issue_login(
        tx,
        &headers,
        project.id,
        id,
        input.website_transaction.as_deref(),
    )
    .await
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
    mut tx: Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    id: Uuid,
    website_transaction: Option<&str>,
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
    tx.commit().await?;
    let body = match website_transaction.filter(|value| value.len() == 43 && oidc::pkce(value)) {
        Some(transaction) => {
            Json(json!({"review":security::authorization_review(transaction, &session)}))
                .into_response()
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

pub async fn session(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
) -> Result<Option<(Uuid, Vec<u8>)>> {
    let Some(value) = security::cookie(headers, COOKIE) else {
        return Ok(None);
    };
    Ok(sqlx::query_as(&format!(
        "UPDATE project_sessions AS s SET last_seen=clock_timestamp()
           FROM project_users u WHERE {SESSION_VALID} RETURNING s.user_id,s.digest"
    ))
    .bind(digest(&value))
    .bind(project)
    .fetch_optional(&mut **tx)
    .await?)
}
async fn account(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let mut tx = active(&app, &project).await?;
    let (id, _) = session(&mut tx, &headers, project.id)
        .await?
        .ok_or_else(Error::unauthorized)?;
    let email: String =
        sqlx::query_scalar("SELECT email FROM project_users WHERE project_id=$1 AND id=$2")
            .bind(project.id)
            .bind(id)
            .fetch_one(&mut *tx)
            .await?;
    let apps = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',c.id,'name',c.name,'login_uri',c.login_uri)
        FROM clients c WHERE c.project_id=$1 AND EXISTS (
            SELECT 1 FROM website_access_sources w
            WHERE w.project_id=c.project_id AND w.client_id=c.id AND w.user_id=$2) ORDER BY c.name,c.id",
    )
    .bind(project.id)
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let profile = project_profile::read(&mut tx, project.id, id).await?;
    let connections = mcp::member_connections(&mut tx, project.id, id).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":id,"email":email,"profile":profile,"apps":apps,"connections":connections}),
    ))
}
