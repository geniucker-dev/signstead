#[path = "console_domains.rs"]
mod domains;
pub(crate) use domains::invalidate_pending_domain_checks;

#[path = "console_admins.rs"]
mod admins;
pub(crate) use admins::invalidate_sessions;
pub use admins::{authority_lock, issue_recovery};

use crate::*;
use axum::{
    extract::{Path, Request},
    routing::{get, post},
};
use security::{digest, token};

pub(crate) const COOKIE: &str = "__Host-signstead-console";
pub(crate) const PROJECTS: &str = "SELECT id,name,host,state,issuer,probe,candidate_host,
    domain_external,domain_operator_bound,domain_verified,COALESCE(domain_expires_at>clock_timestamp(),false) AS domain_live,
    domain_revision,domain_expires_at::text AS domain_deadline FROM projects";

pub fn router() -> Router<App> {
    Router::new()
        .merge(admins::router())
        .merge(domains::router())
        .route(
            "/api/console/csrf",
            get(async |headers: HeaderMap| csrf(&headers)),
        )
        .route("/api/console/claim", post(claim))
        .route("/api/console/login", post(login))
        .route("/api/console/logout", post(logout))
        .route("/api/console/projects", get(list).post(domains::create))
        .route("/api/console/audit", get(audit_log::instance))
        .route("/api/console/audit/export", get(audit_log::instance_export))
        .route("/api/console/projects/{id}/audit", get(audit_log::project))
        .route(
            "/api/console/projects/{id}/audit/export",
            get(audit_log::project_export),
        )
        .route("/api/console/projects/{id}", get(details))
        .route(
            "/api/console/projects/{id}/delivery-status",
            get(delivery_status),
        )
        .route(
            "/api/console/administrators/delivery-status",
            get(instance_delivery_status),
        )
        .merge(project_handoff::router())
}

pub async fn boundary(State(app): State<App>, req: Request, next: Next) -> Result<Response> {
    if authority(&req).as_deref() != Some(&app.0.admin) {
        return Err(Error::missing());
    }
    if security::requires_browser_guard(req.method()) {
        security::guard(req.headers(), &format!("https://{}", app.0.admin))?;
    }
    Ok(next.run(req).await)
}

async fn bootstrap_lock(tx: &mut Tx<'_>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock(732402177)")
        .execute(&mut **tx)
        .await?;
    if sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT 1 FROM console_users)")
        .fetch_one(&mut **tx)
        .await?
    {
        return Err(Error::conflict("already_claimed"));
    }
    Ok(())
}

pub async fn bootstrap(db: &PgPool) -> Result<String> {
    let mut tx = db.begin().await?;
    bootstrap_lock(&mut tx).await?;
    let token = token();
    sqlx::query("INSERT INTO bootstrap (digest,expires_at) VALUES ($1,clock_timestamp()+interval '15 minutes')
        ON CONFLICT (singleton) DO UPDATE SET digest=excluded.digest, expires_at=excluded.expires_at")
        .bind(digest(&token)).execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(token)
}

#[derive(Deserialize)]
struct Claim {
    token: String,
    #[serde(flatten)]
    credentials: Credentials,
}

async fn claim(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Claim>,
) -> Result<Response> {
    let email = security::email(&input.credentials.email)?;
    let proof = digest(&input.token);
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM bootstrap WHERE digest=$1 AND expires_at>clock_timestamp())",
    )
    .bind(&proof)
    .fetch_one(&app.0.db)
    .await?;
    if !exists {
        return Err(Error::bad("invalid_claim"));
    }
    let password = new_password(&app, input.credentials.password).await?;
    let mut tx = app.0.db.begin().await?;
    bootstrap_lock(&mut tx).await?;
    let consumed =
        sqlx::query("DELETE FROM bootstrap WHERE digest=$1 AND expires_at>clock_timestamp()")
            .bind(proof)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if consumed != 1 {
        return Err(Error::bad("invalid_claim"));
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO console_users (id,email,password_hash) VALUES ($1,$2,$3)")
        .bind(id)
        .bind(email)
        .bind(password)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        None,
        AuditActor::Instance(id),
        "console.claimed",
        &id.to_string(),
    )
    .await?;
    issue_session(tx, &headers, id).await
}

async fn login(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Credentials>,
) -> Result<Response> {
    let email = security::email(&input.email)?;
    app.limit(None, "console.login", &email)?;
    let row = sqlx::query_as::<_, (Uuid, String)>(
        "SELECT id,password_hash FROM console_users WHERE email=$1 AND disabled_at IS NULL",
    )
    .bind(email)
    .fetch_optional(&app.0.db)
    .await?;
    if !password(&app, input.password, row.as_ref().map(|(_, h)| h.clone())).await? {
        return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    let (id, verified_hash) = row.ok_or_else(Error::unauthorized)?;
    let mut tx = app.0.db.begin().await?;
    admins::authority_lock(&mut tx, false).await?;
    let current: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM console_users WHERE id=$1 AND password_hash=$2 AND disabled_at IS NULL)",
    ).bind(id).bind(verified_hash).fetch_one(&mut *tx).await?;
    if !current {
        return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    audit(
        &mut tx,
        None,
        AuditActor::Instance(id),
        "console.login",
        &id.to_string(),
    )
    .await?;
    issue_session(tx, &headers, id).await
}

pub(crate) async fn issue_session(
    mut tx: Tx<'_>,
    headers: &HeaderMap,
    id: Uuid,
) -> Result<Response> {
    clear_session(&mut tx, headers).await?;
    let value = token();
    let session_id: Uuid = sqlx::query_scalar(
        "INSERT INTO console_sessions (digest,user_id) VALUES ($1,$2) RETURNING id",
    )
    .bind(digest(&value))
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok((
        [
            (
                header::SET_COOKIE,
                security::set_cookie(COOKIE, &value, 604800),
            ),
            (
                header::HeaderName::from_static("x-signstead-session-id"),
                session_id.to_string(),
            ),
        ],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}
async fn clear_session(tx: &mut Tx<'_>, headers: &HeaderMap) -> Result<()> {
    if let Some(value) = security::cookie(headers, COOKIE) {
        sqlx::query("DELETE FROM console_sessions WHERE digest=$1")
            .bind(digest(&value))
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
async fn logout(State(app): State<App>, headers: HeaderMap) -> Result<Response> {
    let mut tx = app.0.db.begin().await?;
    clear_session(&mut tx, &headers).await?;
    tx.commit().await?;
    Ok(security::signed_out(COOKIE))
}

pub(crate) const SESSION_VALID: &str = "s.user_id=u.id AND u.disabled_at IS NULL AND s.digest=$1
    AND s.expires_at>clock_timestamp() AND s.last_seen>clock_timestamp()-interval '12 hours'";

pub(crate) async fn actor(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    recent: bool,
) -> Result<(Uuid, String)> {
    let (id, email, _) = actor_session(tx, headers, recent).await?;
    Ok((id, email))
}

async fn actor_session(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    recent: bool,
) -> Result<(Uuid, String, Uuid)> {
    admins::authority_lock(tx, false).await?;
    let proof = security::cookie(headers, COOKIE).ok_or_else(Error::unauthorized)?;
    let proof = digest(&proof);
    let touch_due = project::SESSION_TOUCH_DUE;
    // Keep authorization ordered against logout while allowing concurrent reads.
    let (id, email, session, fresh, needs_touch): (Uuid, String, Uuid, bool, bool) = sqlx::query_as(
        &format!("SELECT u.id,u.email,s.id,s.authenticated_at>clock_timestamp()-interval '10 minutes',
         {touch_due} FROM console_sessions s,console_users u WHERE {SESSION_VALID} FOR KEY SHARE OF s"),
    )
    .bind(&proof)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(Error::unauthorized)?;
    if let Some(expected) = headers.get("x-signstead-delivery-session")
        && expected
            .to_str()
            .ok()
            .and_then(|value| value.parse::<Uuid>().ok())
            != Some(session)
    {
        return Err(Error::conflict("security_session_changed"));
    }
    if recent && !fresh {
        return Err(Error::bad("recent_login_required"));
    }
    if needs_touch {
        sqlx::query(&format!(
            "UPDATE console_sessions AS s SET last_seen=clock_timestamp()
             FROM console_users u WHERE {SESSION_VALID} AND {touch_due}",
        ))
        .bind(proof)
        .execute(&mut **tx)
        .await?;
    }
    Ok((id, email, session))
}

pub(crate) async fn instance_actor(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    recent: bool,
) -> Result<(Uuid, String)> {
    actor(tx, headers, recent).await
}

pub(crate) async fn delivery_actor(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
) -> Result<(Uuid, String, Uuid)> {
    let session = actor_session(tx, headers, true).await?;
    security::require_delivery_session(headers, session.2)?;
    Ok(session)
}

pub(crate) async fn locked_project(tx: &mut Tx<'_>, id: Uuid) -> Result<Project> {
    sqlx::query_as(&format!("{PROJECTS} WHERE id=$1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(Error::missing)
}

async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    let (user, email, session) = actor_session(&mut tx, &headers, false).await?;
    let projects: Vec<Value> = sqlx::query_scalar(&format!(
        "SELECT (to_jsonb(p) - 'probe') || jsonb_build_object('active_admin_count', n.count,
            'needs_admin_bootstrap', p.state='active' AND n.count=0)
         FROM ({PROJECTS}) p CROSS JOIN LATERAL ({}) n ORDER BY p.name,p.id",
        project_admin::ADMIN_COUNT_BY_PROJECT,
    ))
    .fetch_all(&mut *tx)
    .await?;
    let has_passkeys = crate::passkeys::has_keys(&mut tx, None, &app.0.admin, user).await?;
    tx.commit().await?;
    let mut hosts: Vec<_> = app.0.reserved.iter().collect();
    hosts.sort();
    Ok(Json(
        json!({"projects":projects,"has_passkeys":has_passkeys,"hosts":hosts,"email":email,"current_session_id":session}),
    ))
}

// An open delivery dialog checks current scope without refreshing idle time.
async fn delivery_status(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    delivery_scope(&app, &headers, Some(id)).await
}

async fn instance_delivery_status(
    State(app): State<App>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    delivery_scope(&app, &headers, None).await
}

async fn delivery_scope(
    app: &App,
    headers: &HeaderMap,
    project: Option<Uuid>,
) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    admins::authority_lock(&mut tx, false).await?;
    let proof = security::cookie(headers, COOKIE).ok_or_else(Error::unauthorized)?;
    let (_, email, session): (Uuid, String, Uuid) = sqlx::query_as(&format!(
        "SELECT u.id,u.email,s.id FROM console_sessions s,console_users u WHERE {SESSION_VALID}"
    ))
    .bind(digest(&proof))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::unauthorized)?;
    let state = if let Some(id) = project {
        Some(
            sqlx::query_scalar::<_, String>("SELECT state FROM projects WHERE id=$1 FOR SHARE")
                .bind(id)
                .fetch_optional(&mut *tx)
                .await?
                .ok_or_else(Error::missing)?,
        )
    } else {
        None
    };
    tx.commit().await?;
    Ok(Json(
        json!({"email":email,"current_session_id":session,"state":state}),
    ))
}

async fn details(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    instance_actor(&mut tx, &headers, false).await?;
    let project: Project = sqlx::query_as(&format!("{PROJECTS} WHERE id=$1 FOR SHARE"))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(Error::missing)?;
    let admins: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',id,'email',email,'disabled',disabled_at IS NOT NULL)
         FROM project_users WHERE project_id=$1 AND role='admin' ORDER BY email",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let pending = project_handoff::pending(&mut tx, id).await?;
    let summary: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'application_count', (SELECT count(*) FROM oauth_clients WHERE project_id=$1 AND (NOT dynamic OR dynamic_approved)),
            'resource_count', (SELECT count(*) FROM api_resources WHERE project_id=$1),
            'member_count', (SELECT count(*) FROM project_users WHERE project_id=$1),
            'active_admin_count', (SELECT count(*) FROM project_users
                WHERE project_id=$1 AND role='admin' AND disabled_at IS NULL),
            'group_count', (SELECT count(*) FROM project_groups WHERE project_id=$1),
            'applications', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                'id',a.id,'name',a.name,'enabled',a.enabled,'client_type',a.client_type,
                'capabilities',array_remove(ARRAY[
                    CASE WHEN a.oidc_enabled THEN 'oidc' END,
                    CASE WHEN NOT a.oidc_enabled OR EXISTS (SELECT FROM client_resource_access b
                        WHERE (b.project_id,b.client_id)=(a.project_id,a.id)) THEN 'api' END],NULL)) ORDER BY a.name,a.id)
                FROM oauth_clients a WHERE a.project_id=$1 AND (NOT a.dynamic OR a.dynamic_approved)),'[]'::jsonb),
            'resources', COALESCE((SELECT jsonb_agg(jsonb_build_object(
                'id',r.id,'name',r.name,'uri',r.uri,'enabled',r.enabled) ORDER BY r.name,r.id)
                FROM api_resources r WHERE r.project_id=$1),'[]'::jsonb))",
    ).bind(id).fetch_one(&mut *tx).await?;
    let domain_record = domains::dns_record(&app, &mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"project":project,"domain_record":domain_record,"admins":admins,
        "pending_admin_invites":pending,"summary":summary}),
    ))
}

pub(crate) fn label(raw: &str) -> Result<&str> {
    let value = raw.trim();
    if value.is_empty() || value.chars().count() > 100 || value.chars().any(char::is_control) {
        return Err(Error::bad("invalid_name"));
    }
    Ok(value)
}
