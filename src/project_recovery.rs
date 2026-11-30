use crate::*;
use axum::{Extension, extract::Path, routing::post};
use security::{digest, token};

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/project/recover", post(preview))
        .route("/api/project/recover/finish", post(finish))
}

#[derive(Deserialize)]
pub(crate) struct Issue {
    user: Uuid,
    #[serde(default)]
    revoke_passkeys: bool,
}

pub(crate) async fn issue(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Issue>,
) -> Result<Json<Value>> {
    let (mut tx, actor, project) = console::active_admin(&app, &headers, project, true).await?;
    let target: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM project_users WHERE project_id=$1 AND id=$2 AND disabled_at IS NULL)",
    )
    .bind(project.id)
    .bind(input.user)
    .fetch_one(&mut *tx)
    .await?;
    if !target {
        return Err(Error::missing());
    }
    app.limit(Some(project.id), "member.recovery", &input.user.to_string())?;
    let secret = token();
    let revoke:bool=sqlx::query_scalar("INSERT INTO project_recoveries (project_id,user_id,digest,revoke_passkeys,issuer_id)
        VALUES ($1,$2,$3,$4,$5) ON CONFLICT(project_id,user_id) DO UPDATE SET digest=excluded.digest,
        revoke_passkeys=excluded.revoke_passkeys OR (project_recoveries.revoke_passkeys AND project_recoveries.expires_at>clock_timestamp()),
        expires_at=excluded.expires_at,issuer_id=excluded.issuer_id RETURNING revoke_passkeys")
        .bind(project.id).bind(input.user).bind(digest(&secret)).bind(input.revoke_passkeys).bind(actor).fetch_one(&mut *tx).await?;
    if revoke {
        invalidate_sessions(&mut tx, project.id, input.user).await?;
        passkeys::invalidate(&mut tx, Some(project.id), input.user, true).await?;
    }
    audit(
        &mut tx,
        Some(project.id),
        Some(actor),
        if revoke {
            "member.compromise_recovery_issued"
        } else {
            "member.recovery_issued"
        },
        &input.user.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"url":format!("{}/recover#token={secret}",project.origin()?),"recovery":true,"revoke_passkeys":revoke}),
    ))
}

// Called by the role or recovery transaction under the exclusive authority lock.
pub(crate) async fn revoke_issued(
    tx: &mut Tx<'_>,
    issuer: Uuid,
    project: Option<Uuid>,
    force: bool,
) -> Result<()> {
    sqlx::query(&format!(
        "DELETE FROM project_recoveries r WHERE r.issuer_id=$1
        AND ($2::uuid IS NULL OR r.project_id=$2) AND ($3 OR NOT ({ISSUER_ACTIVE}))"
    ))
    .bind(issuer)
    .bind(project)
    .bind(force)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

const ISSUER_ACTIVE:&str="EXISTS(SELECT 1 FROM console_users c WHERE c.id=r.issuer_id AND c.disabled_at IS NULL
    AND (c.instance_admin OR EXISTS(SELECT 1 FROM project_admins p WHERE p.user_id=c.id AND p.project_id=r.project_id)))";

async fn lock_recovery(app: &App, project: &Project, lock: &'static str) -> Result<Tx<'static>> {
    let mut tx = app.0.db.begin().await?;
    console::authority_lock(&mut tx, false).await?;
    project::require_active(&mut tx, project, lock).await?;
    Ok(tx)
}

fn invalid() -> Error {
    Error::bad("invalid_member_recovery")
}

#[derive(Deserialize)]
struct Preview {
    token: String,
}

async fn preview(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    Json(input): Json<Preview>,
) -> Result<Json<Value>> {
    let mut tx = lock_recovery(&app, &project, "FOR SHARE").await?;
    let (email, revoke): (String, bool) = sqlx::query_as(
        &format!("SELECT u.email,r.revoke_passkeys FROM project_recoveries r
        JOIN project_users u ON (u.project_id,u.id)=(r.project_id,r.user_id)
        WHERE r.project_id=$1 AND r.digest=$2 AND r.expires_at>clock_timestamp() AND u.disabled_at IS NULL AND {ISSUER_ACTIVE}"),
    )
    .bind(project.id)
    .bind(digest(&input.token))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    tx.commit().await?;
    Ok(Json(json!({"email":email,"revoke_passkeys":revoke})))
}

pub(crate) async fn invalidate_sessions(tx: &mut Tx<'_>, project: Uuid, user: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM project_sessions WHERE project_id=$1 AND user_id=$2")
        .bind(project)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    sqlx::query("DELETE FROM mcp_grants WHERE project_id=$1 AND user_id=$2")
        .bind(project)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Deserialize)]
struct Reset {
    token: String,
    password: String,
}

async fn finish(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Reset>,
) -> Result<Response> {
    let proof = digest(&input.token);
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM project_recoveries
        WHERE project_id=$1 AND digest=$2 AND expires_at>clock_timestamp())",
    )
    .bind(project.id)
    .bind(&proof)
    .fetch_one(&app.0.db)
    .await?;
    if !exists {
        return Err(invalid());
    }
    let password = new_password(&app, input.password).await?;
    let mut tx = lock_recovery(&app, &project, "FOR UPDATE").await?;
    let (user,revoke): (Uuid,bool) = sqlx::query_as(&format!("DELETE FROM project_recoveries r
        WHERE project_id=$1 AND digest=$2 AND expires_at>clock_timestamp() AND EXISTS (SELECT 1 FROM project_users u WHERE (u.project_id,u.id)=(r.project_id,r.user_id) AND u.disabled_at IS NULL) AND {ISSUER_ACTIVE} RETURNING user_id,revoke_passkeys"))
        .bind(project.id).bind(proof).fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
    sqlx::query("UPDATE project_users SET password_hash=$3 WHERE project_id=$1 AND id=$2")
        .bind(project.id)
        .bind(user)
        .bind(password)
        .execute(&mut *tx)
        .await?;
    invalidate_sessions(&mut tx, project.id, user).await?;
    passkeys::invalidate(&mut tx, Some(project.id), user, revoke).await?;
    audit(
        &mut tx,
        Some(project.id),
        Some(user),
        if revoke {
            "member.compromise_recovery_completed"
        } else {
            "member.recovery_completed"
        },
        &user.to_string(),
    )
    .await?;
    project::issue(tx, &headers, project.id, user).await
}
