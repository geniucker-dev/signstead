#[path = "console_admins.rs"]
mod admins;
pub use admins::issue_recovery;

#[path = "console_groups.rs"]
mod groups;

use crate::*;
use axum::{
    extract::{Path, Request},
    routing::{get, post},
};
use security::{digest, token};

const COOKIE: &str = "__Host-signstead-console";
const PROJECTS: &str = "SELECT id,name,host,state,issuer,probe FROM projects";

pub fn router() -> Router<App> {
    Router::new()
        .merge(groups::router())
        .merge(admins::router())
        .route(
            "/api/console/csrf",
            get(async |headers: HeaderMap| csrf(&headers)),
        )
        .route("/api/console/claim", post(claim))
        .route("/api/console/login", post(login))
        .route("/api/console/reauthenticate", post(reauthenticate))
        .route("/api/console/logout", post(logout))
        .route("/api/console/projects", get(list).post(create))
        .route("/api/console/projects/{id}", get(details))
        .route("/api/console/projects/{id}/activate", post(activate))
        .route("/api/console/projects/{id}/retire", post(retire))
        .route("/api/console/projects/{id}/invite", post(invite))
        .route("/api/console/projects/{id}/clients", post(client))
        .route("/api/console/projects/{id}/grant", post(grant))
}

pub async fn boundary(State(app): State<App>, req: Request, next: Next) -> Result<Response> {
    if authority(req.headers()) != Some(&app.0.admin) {
        return Err(Error::missing());
    }
    if req.method() == axum::http::Method::POST {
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
    sqlx::query(
        "INSERT INTO console_users (id,email,password_hash,instance_admin) VALUES ($1,$2,$3,true)",
    )
    .bind(id)
    .bind(email)
    .bind(password)
    .execute(&mut *tx)
    .await?;
    audit(&mut tx, None, Some(id), "console.claimed", &id.to_string()).await?;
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
    audit(&mut tx, None, Some(id), "console.login", &id.to_string()).await?;
    issue_session(tx, &headers, id).await
}

#[derive(Deserialize)]
struct Reauthentication {
    password: String,
}

async fn reauthenticate(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Reauthentication>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (id, email) = actor(&mut tx, &headers, false).await?;
    app.limit(None, "console.reauthenticate", &email)?;
    let hash: String = sqlx::query_scalar("SELECT password_hash FROM console_users WHERE id=$1")
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
    if !password(&app, input.password, Some(hash)).await? {
        return Err(Error(StatusCode::UNAUTHORIZED, "invalid_credentials"));
    }
    let proof = security::cookie(&headers, COOKIE).ok_or_else(Error::unauthorized)?;
    let updated = sqlx::query(
        "UPDATE console_sessions SET authenticated_at=clock_timestamp()
        WHERE digest=$1 AND expires_at>clock_timestamp()",
    )
    .bind(digest(&proof))
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated != 1 {
        return Err(Error::unauthorized());
    }
    audit(
        &mut tx,
        None,
        Some(id),
        "console.reauthenticated",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn issue_session(mut tx: Tx<'_>, headers: &HeaderMap, id: Uuid) -> Result<Response> {
    clear_session(&mut tx, headers).await?;
    let value = token();
    sqlx::query("INSERT INTO console_sessions (digest,user_id) VALUES ($1,$2)")
        .bind(digest(&value))
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok((
        [(
            header::SET_COOKIE,
            security::set_cookie(COOKIE, &value, 604800),
        )],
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
    Ok((
        [(header::SET_COOKIE, security::set_cookie(COOKIE, "", 0))],
        StatusCode::NO_CONTENT,
    )
        .into_response())
}

async fn actor(tx: &mut Tx<'_>, headers: &HeaderMap, recent: bool) -> Result<(Uuid, String)> {
    admins::authority_lock(tx, false).await?;
    let proof = security::cookie(headers, COOKIE).ok_or_else(Error::unauthorized)?;
    let (id, email, fresh): (Uuid, String, bool) = sqlx::query_as(
        "UPDATE console_sessions AS s SET last_seen=clock_timestamp() FROM console_users u
         WHERE s.user_id=u.id AND u.disabled_at IS NULL AND digest=$1 AND expires_at>clock_timestamp()
         AND last_seen>clock_timestamp()-interval '12 hours'
         RETURNING u.id,u.email,s.authenticated_at>clock_timestamp()-interval '10 minutes'",
    )
    .bind(digest(&proof))
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(Error::unauthorized)?;
    if recent && !fresh {
        return Err(Error::bad("recent_login_required"));
    }
    Ok((id, email))
}

async fn instance_actor(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    recent: bool,
) -> Result<(Uuid, String)> {
    let (id, email) = actor(tx, headers, recent).await?;
    if !is_instance(tx, id).await? {
        return Err(Error::forbidden());
    }
    Ok((id, email))
}

async fn is_instance(tx: &mut Tx<'_>, user: Uuid) -> Result<bool> {
    Ok(
        sqlx::query_scalar("SELECT instance_admin FROM console_users WHERE id=$1")
            .bind(user)
            .fetch_one(&mut **tx)
            .await?,
    )
}

async fn require_project(tx: &mut Tx<'_>, user: Uuid, project: Uuid) -> Result<()> {
    let allowed: bool = sqlx::query_scalar(
        "SELECT instance_admin OR EXISTS(SELECT 1 FROM project_admins WHERE user_id=$1 AND project_id=$2)
         FROM console_users WHERE id=$1",
    ).bind(user).bind(project).fetch_one(&mut **tx).await?;
    if !allowed {
        return Err(Error::missing());
    }
    Ok(())
}

async fn locked_project(tx: &mut Tx<'_>, id: Uuid) -> Result<Project> {
    sqlx::query_as(&format!("{PROJECTS} WHERE id=$1 FOR UPDATE"))
        .bind(id)
        .fetch_optional(&mut **tx)
        .await?
        .ok_or_else(Error::missing)
}

async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    let (user, email) = actor(&mut tx, &headers, false).await?;
    let instance_admin = is_instance(&mut tx, user).await?;
    let projects = sqlx::query_as::<_, Project>(&format!(
        "{PROJECTS} WHERE $1 OR EXISTS(
            SELECT 1 FROM project_admins a WHERE a.project_id=projects.id AND a.user_id=$2)
            ORDER BY name,id"
    ))
    .bind(instance_admin)
    .bind(user)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    let mut hosts: Vec<_> = if instance_admin {
        app.0.reserved.iter().collect()
    } else {
        Vec::new()
    };
    hosts.sort();
    Ok(Json(
        json!({"projects":projects,"hosts":hosts,"email":email,"instance_admin":instance_admin}),
    ))
}

async fn details(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    let (user, _) = actor(&mut tx, &headers, false).await?;
    require_project(&mut tx, user, id).await?;
    let project: Project = sqlx::query_as(&format!("{PROJECTS} WHERE id=$1 FOR SHARE"))
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(Error::missing)?;
    let members = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',id,'email',email)
        FROM project_users WHERE project_id=$1 ORDER BY email",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let clients = sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('id',id,'name',name,
        'redirect_uri',redirect_uri,'login_uri',login_uri,'token_auth_method',token_auth_method,'allow_no_pkce',allow_no_pkce) FROM clients WHERE project_id=$1 ORDER BY name,id")
        .bind(id).fetch_all(&mut *tx).await?;
    let grants = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('client_id',client_id,'user_id',user_id)
        FROM website_grants WHERE project_id=$1",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let groups = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',g.id,'name',g.name,'member_ids',ARRAY(
            SELECT m.user_id FROM group_members m
            WHERE m.project_id=g.project_id AND m.group_id=g.id ORDER BY m.user_id))
         FROM project_groups g WHERE g.project_id=$1 ORDER BY lower(g.name),g.id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let group_grants = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('client_id',client_id,'group_id',group_id)
         FROM website_group_grants WHERE project_id=$1 ORDER BY client_id,group_id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let access = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('client_id',client_id,'user_id',user_id,'group_id',group_id)
         FROM website_access_sources WHERE project_id=$1 ORDER BY client_id,user_id,group_id",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    let events = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('action',a.action,'target',a.target,'at',a.created_at,
        'actor',COALESCE(u.email,a.actor_id::text))
        FROM audit_events a LEFT JOIN console_users u ON u.id=a.actor_id
        WHERE a.project_id=$1 ORDER BY a.created_at DESC,a.id LIMIT 50",
    )
    .bind(id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"project":project,"members":members,"clients":clients,"grants":grants,"groups":groups,"group_grants":group_grants,"access":access,"events":events}),
    ))
}

fn label(raw: &str) -> Result<&str> {
    let value = raw.trim();
    if value.is_empty() || value.chars().count() > 100 || value.chars().any(char::is_control) {
        return Err(Error::bad("invalid_name"));
    }
    Ok(value)
}

#[derive(Deserialize)]
struct NewProject {
    name: String,
    host: String,
}
async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<NewProject>,
) -> Result<Json<Value>> {
    let name = label(&input.name)?;
    let host = security::host(&input.host)?;
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    if !app.0.reserved.contains(&host) {
        return Err(Error::bad("host_unavailable"));
    }
    let id = Uuid::new_v4();
    sqlx::query("INSERT INTO projects (id,name,host,probe) VALUES ($1,$2,$3,$4)")
        .bind(id)
        .bind(name)
        .bind(&host)
        .bind(token())
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        Some(id),
        Some(actor),
        "domain.reserved_by_operator",
        &host,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}

#[derive(Deserialize)]
struct Proof {
    probe: String,
}
async fn activate(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Proof>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state == "active" {
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    if project.state != "draft" || !app.0.reserved.contains(&project.host) {
        return Err(Error::bad("host_unavailable"));
    }
    if !security::equal(project.probe.as_bytes(), input.probe.trim().as_bytes()) {
        return Err(Error::bad("invalid_probe"));
    }
    let _permit = app.0.key_slots.try_acquire().map_err(|_| Error::busy())?;
    let (kid, envelope, jwk) = security::signing_key(app.0.kek, id).await?;
    sqlx::query("INSERT INTO signing_keys VALUES ($1,$2,1,$3,$4)")
        .bind(id)
        .bind(kid)
        .bind(envelope)
        .bind(jwk)
        .execute(&mut *tx)
        .await?;
    sqlx::query("UPDATE projects SET state='active',issuer='https://' || host,activated_at=clock_timestamp(),probe='' WHERE id=$1")
        .bind(id).execute(&mut *tx).await?;
    audit(
        &mut tx,
        Some(id),
        Some(actor),
        "domain.activated_after_operator_probe",
        &project.host,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn retire(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state == "draft" {
        sqlx::query("UPDATE audit_events SET project_id=NULL WHERE project_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM projects WHERE id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            None,
            Some(actor),
            "domain.draft_released",
            &project.host,
        )
        .await?;
    } else if project.state == "active" {
        for statement in [
            "DELETE FROM project_sessions WHERE project_id=$1",
            "DELETE FROM authorizations WHERE project_id=$1",
            "DELETE FROM invites WHERE project_id=$1 AND consumed_at IS NULL",
            "UPDATE projects SET state='retired' WHERE id=$1",
        ] {
            sqlx::query(statement).bind(id).execute(&mut *tx).await?;
        }
        audit(
            &mut tx,
            Some(id),
            Some(actor),
            "domain.retired",
            &project.host,
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn active_admin(
    app: &App,
    headers: &HeaderMap,
    id: Uuid,
    recent: bool,
) -> Result<(Tx<'static>, Uuid, Project)> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = actor(&mut tx, headers, recent).await?;
    require_project(&mut tx, actor, id).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state != "active" {
        return Err(Error::bad("project_not_active"));
    }
    Ok((tx, actor, project))
}

#[derive(Deserialize)]
struct Invite {
    email: String,
    #[serde(default)]
    group_ids: HashSet<Uuid>,
}
async fn invite(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Invite>,
) -> Result<Json<Value>> {
    let email = security::email(&input.email)?;
    let (mut tx, actor, project) = active_admin(&app, &headers, id, false).await?;
    let groups: Vec<Uuid> = input.group_ids.into_iter().collect();
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM project_groups WHERE project_id=$1 AND id=ANY($2)",
    )
    .bind(id)
    .bind(&groups)
    .fetch_one(&mut *tx)
    .await?;
    if found as usize != groups.len() {
        return Err(Error::missing());
    }
    let exists = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM project_users WHERE project_id=$1 AND email=$2)",
    )
    .bind(id)
    .bind(&email)
    .fetch_one(&mut *tx)
    .await?;
    if exists {
        return Err(Error::conflict("already_member"));
    }
    sqlx::query("DELETE FROM invites WHERE project_id=$1 AND email=$2 AND consumed_at IS NULL")
        .bind(id)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    let token = token();
    let proof = digest(&token);
    sqlx::query("INSERT INTO invites (project_id,digest,email) VALUES ($1,$2,$3)")
        .bind(id)
        .bind(&proof)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "INSERT INTO invite_groups (project_id,invite_digest,group_id)
         SELECT $1,$2,id FROM unnest($3::uuid[]) AS selected(id)",
    )
    .bind(id)
    .bind(proof)
    .bind(&groups)
    .execute(&mut *tx)
    .await?;
    audit(&mut tx, Some(id), Some(actor), "member.invited", &email).await?;
    for group in groups {
        audit(
            &mut tx,
            Some(id),
            Some(actor),
            "group.invite_selected",
            &format!("{group}/{email}"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(
        json!({"url":format!("{}/invite#token={token}",project.origin()?)}),
    ))
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum TokenAuthMethod {
    #[default]
    ClientSecretBasic,
    ClientSecretPost,
}
impl TokenAuthMethod {
    fn as_str(self) -> &'static str {
        match self {
            Self::ClientSecretBasic => "client_secret_basic",
            Self::ClientSecretPost => "client_secret_post",
        }
    }
}

#[derive(Deserialize)]
struct Client {
    name: String,
    redirect_uri: String,
    login_uri: String,
    trusted: bool,
    #[serde(default)]
    token_auth_method: TokenAuthMethod,
    #[serde(default)]
    allow_no_pkce: bool,
}
async fn client(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Client>,
) -> Result<Json<Value>> {
    let name = label(&input.name)?;
    let redirect = security::website_url(&input.redirect_uri)?;
    let login = security::website_url(&input.login_uri)?;
    if !input.trusted
        || (input.allow_no_pkce
            && !matches!(input.token_auth_method, TokenAuthMethod::ClientSecretPost))
        || redirect.origin() != login.origin()
        || redirect.query_pairs().any(|(key, _)| {
            matches!(
                key.as_ref(),
                "code" | "state" | "iss" | "error" | "error_description"
            )
        })
    {
        return Err(Error::bad("invalid_client"));
    }
    let (mut tx, actor, project) = active_admin(&app, &headers, id, true).await?;
    let reserved = |host| {
        host == Some(app.0.admin.as_str())
            || app
                .0
                .reserved
                .iter()
                .any(|name| Some(name.as_str()) == host)
    };
    if reserved(redirect.host_str()) || redirect.host_str() == Some(&project.host) {
        return Err(Error::bad("invalid_client"));
    }
    let client = Uuid::new_v4();
    let secret = token();
    sqlx::query("INSERT INTO clients (project_id,id,name,redirect_uri,login_uri,secret_digest,token_auth_method,allow_no_pkce) VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(id)
        .bind(client)
        .bind(name)
        .bind(redirect.as_str())
        .bind(login.as_str())
        .bind(digest(&secret))
        .bind(input.token_auth_method.as_str())
        .bind(input.allow_no_pkce)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        Some(id),
        Some(actor),
        "website.trusted_client_created",
        &client.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":client,"secret":secret})))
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
    Path(id): Path<Uuid>,
    Json(input): Json<Grant>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, id, false).await?;
    let valid = sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS(SELECT 1 FROM clients c JOIN project_users u USING (project_id)
        WHERE c.project_id=$1 AND c.id=$2 AND u.id=$3)",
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

    audit(
        &mut tx,
        Some(id),
        Some(actor),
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
