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
        "SELECT EXISTS(SELECT 1 FROM project_users WHERE project_id=$1 AND id=$2)",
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
    sqlx::query("INSERT INTO project_recoveries (project_id,user_id,digest,revoke_passkeys) VALUES ($1,$2,$3,$4)
        ON CONFLICT(project_id,user_id) DO UPDATE SET digest=excluded.digest,revoke_passkeys=excluded.revoke_passkeys,expires_at=excluded.expires_at")
        .bind(project.id).bind(input.user).bind(digest(&secret)).bind(input.revoke_passkeys)
        .execute(&mut *tx).await?;
    if input.revoke_passkeys {
        invalidate_sessions(&mut tx, project.id, input.user).await?;
        passkeys::invalidate(&mut tx, Some(project.id), input.user, true).await?;
    }
    audit(
        &mut tx,
        Some(project.id),
        Some(actor),
        if input.revoke_passkeys {
            "member.compromise_recovery_issued"
        } else {
            "member.recovery_issued"
        },
        &input.user.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"url":format!("{}/recover#token={secret}",project.origin()?),"recovery":true}),
    ))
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
    let mut tx = project::active(&app, &project).await?;
    let (email, revoke): (String, bool) = sqlx::query_as(
        "SELECT u.email,r.revoke_passkeys FROM project_recoveries r
        JOIN project_users u ON (u.project_id,u.id)=(r.project_id,r.user_id)
        WHERE r.project_id=$1 AND r.digest=$2 AND r.expires_at>clock_timestamp()",
    )
    .bind(project.id)
    .bind(digest(&input.token))
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    tx.commit().await?;
    Ok(Json(json!({"email":email,"revoke_passkeys":revoke})))
}

async fn invalidate_sessions(tx: &mut Tx<'_>, project: Uuid, user: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM project_sessions WHERE project_id=$1 AND user_id=$2")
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
    let mut tx = project::changing_session(&app, &project).await?;
    let (user,revoke): (Uuid,bool) = sqlx::query_as("DELETE FROM project_recoveries
        WHERE project_id=$1 AND digest=$2 AND expires_at>clock_timestamp() RETURNING user_id,revoke_passkeys")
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
