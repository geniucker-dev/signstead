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
}

pub async fn boundary(State(app): State<App>, mut req: Request, next: Next) -> Result<Response> {
    let host = authority(req.headers()).ok_or_else(Error::missing)?;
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
}

async fn pending_email(db: &PgPool, project: Uuid, proof: &[u8]) -> Result<String> {
    sqlx::query_scalar("SELECT email FROM invites WHERE project_id=$1 AND digest=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp()")
        .bind(project).bind(proof).fetch_optional(db).await?.ok_or_else(|| Error::bad("invalid_invite"))
}
async fn preview(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    Json(input): Json<Invitation>,
) -> Result<Json<Value>> {
    let (email, groups): (String, Vec<String>) = sqlx::query_as(
        "SELECT i.email, ARRAY(
            SELECT g.name FROM invite_groups ig JOIN project_groups g
              ON (g.project_id,g.id)=(ig.project_id,ig.group_id)
            WHERE ig.project_id=i.project_id AND ig.invite_digest=i.digest ORDER BY lower(g.name))
         FROM invites i WHERE i.project_id=$1 AND i.digest=$2 AND i.consumed_at IS NULL
         AND i.expires_at>clock_timestamp()",
    )
    .bind(project.id)
    .bind(digest(&input.token))
    .fetch_optional(&app.0.db)
    .await?
    .ok_or_else(|| Error::bad("invalid_invite"))?;
    Ok(Json(json!({"email":email,"groups":groups})))
}
async fn accept(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Acceptance>,
) -> Result<Response> {
    let proof = digest(&input.token);
    pending_email(&app.0.db, project.id, &proof).await?;
    let hash = new_password(&app, input.password).await?;
    let mut tx = changing_session(&app, &project).await?;
    let email: String = sqlx::query_scalar("UPDATE invites SET consumed_at=clock_timestamp()
        WHERE project_id=$1 AND digest=$2 AND consumed_at IS NULL AND expires_at>clock_timestamp() RETURNING email")
        .bind(project.id).bind(&proof).fetch_optional(&mut *tx).await?.ok_or_else(|| Error::bad("invalid_invite"))?;
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO project_users VALUES ($1,$2,$3,$4)")
        .bind(project.id)
        .bind(id)
        .bind(email)
        .bind(hash)
        .execute(&mut *tx)
        .await?;
    let groups: Vec<Uuid> = sqlx::query_scalar(
        "INSERT INTO group_members (project_id,group_id,user_id)
         SELECT project_id,group_id,$3 FROM invite_groups WHERE project_id=$1 AND invite_digest=$2
         RETURNING group_id",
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
    Json(input): Json<Credentials>,
) -> Result<Response> {
    let email = security::email(&input.email)?;
    app.limit(Some(project.id), "project.login", &email)?;
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id,password_hash FROM project_users WHERE project_id=$1 AND email=$2",
    )
    .bind(project.id)
    .bind(email)
    .fetch_optional(&app.0.db)
    .await?;
    if !password(&app, input.password, row.as_ref().map(|(_, h)| h.clone())).await? {
        return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    let (id, hash) = row.ok_or_else(Error::unauthorized)?;
    let mut tx = changing_session(&app, &project).await?;
    let current: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM project_users WHERE project_id=$1 AND id=$2 AND password_hash=$3)")
        .bind(project.id).bind(id).bind(hash).fetch_one(&mut *tx).await?;
    if !current {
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
    issue(tx, &headers, project.id, id).await
}

async fn clear(tx: &mut Tx<'_>, headers: &HeaderMap, project: Uuid) -> Result<()> {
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
    mut tx: Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    id: Uuid,
) -> Result<Response> {
    clear(&mut tx, headers, project).await?;
    let value = token();
    sqlx::query("INSERT INTO project_sessions (project_id,digest,user_id) VALUES ($1,$2,$3)")
        .bind(project)
        .bind(digest(&value))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((
        [(
            header::SET_COOKIE,
            security::set_cookie(COOKIE, &value, 2592000),
        )],
        StatusCode::NO_CONTENT,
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
    Ok((
        [(header::SET_COOKIE, security::set_cookie(COOKIE, "", 0))],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}
pub async fn session(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
) -> Result<Option<(Uuid, Vec<u8>)>> {
    let Some(value) = security::cookie(headers, COOKIE) else {
        return Ok(None);
    };
    Ok(sqlx::query_as(
        "UPDATE project_sessions SET last_seen=clock_timestamp()
        WHERE project_id=$1 AND digest=$2 AND expires_at>clock_timestamp() AND last_seen>clock_timestamp()-interval '7 days'
        RETURNING user_id,digest",
    )
    .bind(project)
    .bind(digest(&value))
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
    let connections = mcp::member_connections(&mut tx, project.id, id).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":id,"email":email,"apps":apps,"connections":connections}),
    ))
}
