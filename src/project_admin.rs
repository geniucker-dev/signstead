use crate::*;
use axum::{Extension, extract::OriginalUri, routing::post};
use security::{digest, require_delivery_session};

pub(crate) const ADMIN_COUNT_BY_PROJECT: &str = "SELECT count(*) FROM project_users WHERE project_id=p.id AND role='admin' AND disabled_at IS NULL";

pub(crate) fn group_by_id<'a>(
    entries: impl IntoIterator<Item = &'a Value>,
    field: &str,
) -> HashMap<&'a str, Vec<&'a Value>> {
    let mut grouped: HashMap<_, Vec<_>> = HashMap::new();
    for entry in entries {
        if let Some(id) = entry[field].as_str() {
            grouped.entry(id).or_default().push(entry);
        }
    }
    grouped
}

pub(crate) fn router() -> Router<App> {
    Router::new()
        .merge(applications::router())
        .merge(project_groups::router())
        .merge(member_management::router())
        .merge(mcp::admin::router())
        .route("/api/project/admin/workspace", get(workspace))
        .route("/api/project/admin/delivery-status", get(delivery_status))
        .route("/api/project/admin/rename", post(rename))
        .route("/api/project/admin/grant", post(grant))
        .route("/api/project/admin/secrets", post(secret_rotation::change))
        .route(
            "/api/project/admin/secrets/reveal",
            post(secret_rotation::reveal),
        )
        .route(
            "/api/project/admin/recover",
            post(project_recovery::issue_member),
        )
        .route("/api/project/admin/audit", get(audit))
        .route("/api/project/admin/audit/export", get(export))
}

pub(crate) struct AdminSession {
    pub(crate) user: Uuid,
    pub(crate) id: Uuid,
    email: String,
}

impl AdminSession {
    pub(crate) fn audit(&self, project: Uuid) -> AuditActor {
        AuditActor::project(project, self.user)
    }

    pub(crate) fn require_delivery(&self, headers: &HeaderMap) -> Result<()> {
        require_delivery_session(headers, self.id)
    }

    fn delivery_status(&self) -> Value {
        json!({"email":self.email,"current_session_id":self.id,"state":"active"})
    }
}

pub(crate) async fn read(
    app: &App,
    headers: &HeaderMap,
    project: &Project,
) -> Result<(Tx<'static>, AdminSession)> {
    let tx = project::active(app, project).await?;
    authorize(tx, headers, project, false, true).await
}

pub(crate) async fn write(
    app: &App,
    headers: &HeaderMap,
    project: &Project,
) -> Result<(Tx<'static>, AdminSession)> {
    let tx = project::changing_session(app, project).await?;
    authorize(tx, headers, project, true, true).await
}

pub(crate) async fn write_with_kek(
    app: &App,
    headers: &HeaderMap,
    project: &Project,
) -> Result<(Tx<'static>, AdminSession, i32)> {
    let mut tx = app.0.db.begin().await?;
    let version = kek::write_version(&mut tx, &app.0.keys).await?;
    project::require_active(&mut tx, project, "FOR UPDATE").await?;
    let (tx, actor) = authorize(tx, headers, project, true, true).await?;
    Ok((tx, actor, version))
}

pub(crate) async fn write_with_authority(
    app: &App,
    headers: &HeaderMap,
    project: &Project,
) -> Result<(Tx<'static>, AdminSession)> {
    let tx = project::authority_transaction(app, project, "FOR UPDATE").await?;
    authorize(tx, headers, project, true, true).await
}

async fn authorize(
    mut tx: Tx<'static>,
    headers: &HeaderMap,
    project: &Project,
    write: bool,
    touch: bool,
) -> Result<(Tx<'static>, AdminSession)> {
    // The project is locked before reading or touching its sessions.
    let proof = security::cookie(headers, project::COOKIE).ok_or_else(Error::unauthorized)?;
    let proof = digest(&proof);
    let (user, email, role, id, recent, touch_due): (Uuid, String, String, Uuid, bool, bool) =
        sqlx::query_as(&format!(
            "SELECT u.id,u.email,u.role,s.id,
            s.authenticated_at>clock_timestamp()-interval '10 minutes',{}
            FROM project_sessions s,project_users u WHERE {}",
            project::SESSION_TOUCH_DUE,
            project::SESSION_VALID
        ))
        .bind(&proof)
        .bind(project.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(Error::unauthorized)?;
    if role != "admin" {
        return Err(Error::forbidden());
    }
    if write && !recent {
        return Err(Error::bad("recent_login_required"));
    }
    if headers.contains_key("x-signstead-delivery-session") {
        require_delivery_session(headers, id)?;
    }
    if touch && touch_due {
        project::touch_session(&mut tx, project.id, &proof).await?;
    }
    Ok((tx, AdminSession { user, id, email }))
}

async fn delivery_status(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let tx = project::active(&app, &project).await?;
    let (tx, actor) = authorize(tx, &headers, &project, false, false).await?;
    tx.commit().await?;
    Ok(Json(actor.delivery_status()))
}

async fn workspace(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
) -> Result<Json<Value>> {
    let (mut tx, actor) = read(&app, &headers, &project).await?;
    let id = project.id;
    let project: Value = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',id,'name',name,'host',host,'issuer',issuer,'state',state)
        FROM projects WHERE id=$1",
    )
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    let members: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',id,'email',email,'role',role,'disabled',disabled_at IS NOT NULL)
        FROM project_users WHERE project_id=$1 ORDER BY email",
    ).bind(id).fetch_all(&mut *tx).await?;
    let grants: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('client_id',client_id,'user_id',user_id)
        FROM website_grants WHERE project_id=$1",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let groups: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',g.id,'name',g.name,'member_ids',ARRAY(
            SELECT m.user_id FROM group_members m
            WHERE m.project_id=g.project_id AND m.group_id=g.id ORDER BY m.user_id))
         FROM project_groups g WHERE g.project_id=$1 ORDER BY lower(g.name),g.id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let group_grants: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('client_id',client_id,'group_id',group_id)
         FROM website_group_grants WHERE project_id=$1 ORDER BY client_id,group_id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let access: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('client_id',client_id,'user_id',user_id,'group_id',group_id)
         FROM website_access_sources WHERE project_id=$1 ORDER BY client_id,user_id,group_id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let events = audit_log::recent(&mut tx, Some(id)).await?;
    let mut mcp = mcp::admin::configuration(&mut tx, id, None).await?;
    let applications = applications::configuration(
        &mut tx,
        id,
        None,
        mcp["clients"].as_array().map_or(&[], Vec::as_slice),
        mcp["connections"].as_array().map_or(&[], Vec::as_slice),
    )
    .await?;
    let resources = mcp["resources"].take();
    let clients: Vec<_> = applications
        .iter()
        .filter(|client| client["oidc_enabled"] == true)
        .collect();
    let invites = member_management::invitations(&mut tx, id).await?;
    tx.commit().await?;
    Ok(Json(json!({
        "current_account_id":actor.user,"email":actor.email,"current_session_id":actor.id,
        "project":project,"members":members,"invites":invites,"clients":clients,"grants":grants,
        "groups":groups,"group_grants":group_grants,"access":access,"events":events,
        "applications":applications,"resources":resources,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Rename {
    name: String,
}

async fn rename(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Rename>,
) -> Result<StatusCode> {
    let (mut tx, actor) = write(&app, &headers, &project).await?;
    let name = console::label(&input.name)?;
    sqlx::query("UPDATE projects SET name=$2 WHERE id=$1")
        .bind(project.id)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    crate::audit(
        &mut tx,
        Some(project.id),
        actor.audit(project.id),
        "project.renamed",
        &project.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn audit(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    let (tx, _) = read(&app, &headers, &project).await?;
    audit_log::respond_in(tx, Some(project.id), &uri, false).await
}

async fn export(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    let (tx, _) = read(&app, &headers, &project).await?;
    audit_log::respond_in(tx, Some(project.id), &uri, true).await
}
#[derive(Deserialize)]
struct Grant {
    client_id: Uuid,
    user_id: Uuid,
    allow: bool,
}
async fn grant(
    State(app): State<App>,
    headers: HeaderMap,
    axum::Extension(project): axum::Extension<Project>,
    Json(input): Json<Grant>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &project).await?;
    let id = project.id;
    let valid = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM oauth_clients c JOIN project_users u USING (project_id)
        WHERE c.project_id=$1 AND c.id=$2 AND u.id=$3 AND c.oidc_enabled)",
    )
    .bind(id)
    .bind(input.client_id)
    .bind(input.user_id)
    .fetch_one(&mut *tx)
    .await?;
    if !valid {
        return Err(Error::missing());
    }
    if input.allow {
        sqlx::query("INSERT INTO website_grants VALUES ($1,$2,$3) ON CONFLICT DO NOTHING")
            .bind(id)
            .bind(input.client_id)
            .bind(input.user_id)
            .execute(&mut *tx)
            .await?;
    } else {
        sqlx::query(
            "DELETE FROM website_grants WHERE project_id=$1 AND client_id=$2 AND user_id=$3",
        )
        .bind(id)
        .bind(input.client_id)
        .bind(input.user_id)
        .execute(&mut *tx)
        .await?;
        website_access::revoke_lost(&mut tx, id, Some(input.client_id), Some(input.user_id))
            .await?;
    }

    crate::audit(
        &mut tx,
        Some(id),
        actor.audit(id),
        if input.allow {
            "website.assigned"
        } else {
            "website.unassigned"
        },
        &format!("{}/{}", input.client_id, input.user_id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
