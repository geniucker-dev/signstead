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

pub(crate) async fn issue_emergency(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Issue>,
) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _, _) = console::delivery_actor(&mut tx, &headers).await?;
    let project = console::locked_project(&mut tx, id).await?;
    if project.state != "active" {
        return Err(Error::bad("project_not_active"));
    }
    issue(&app, tx, &project, AuditActor::Instance(actor), input).await
}

pub(crate) async fn issue_member(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(project): Extension<Project>,
    Json(input): Json<Issue>,
) -> Result<Json<Value>> {
    let (tx, actor) = project_admin::write_with_authority(&app, &headers, &project).await?;
    actor.require_delivery(&headers)?;
    if input.user == actor.user {
        return Err(Error::conflict("cannot_recover_self"));
    }
    issue(&app, tx, &project, actor.audit(project.id), input).await
}

async fn issue(
    app: &App,
    mut tx: Tx<'_>,
    project: &Project,
    actor: AuditActor,
    input: Issue,
) -> Result<Json<Value>> {
    let (purpose, instance, user) = match actor {
        AuditActor::Instance(user) => ("admin_emergency", Some(user), None),
        AuditActor::Project { user_id, .. } => ("member_reset", None, Some(user_id)),
        AuditActor::System => return Err(Error::internal()),
    };
    let target: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM project_users WHERE project_id=$1 AND id=$2 AND disabled_at IS NULL AND (NOT $3 OR role='admin'))",
    )
    .bind(project.id)
    .bind(input.user)
    .bind(instance.is_some())
    .fetch_one(&mut *tx)
    .await?;
    if !target {
        return Err(Error::missing());
    }
    app.limit(Some(project.id), "member.recovery", &input.user.to_string())?;
    // Keep any active compromise reset in effect when reissuing the link.
    // The caller holds the exclusive project lock throughout this transaction.
    let revoke = input.revoke_passkeys
        || sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM project_recoveries WHERE project_id=$1 AND user_id=$2
            AND revoke_passkeys AND expires_at>clock_timestamp())",
        )
        .bind(project.id)
        .bind(input.user)
        .fetch_one(&mut *tx)
        .await?;
    if revoke {
        member_management::revoke_issued(&mut tx, project.id, input.user).await?;
    }
    let secret = token();
    sqlx::query(
        "INSERT INTO project_recoveries (project_id,user_id,digest,revoke_passkeys,purpose,issuer_instance_id,issuer_project_user_id)
        VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(project_id,user_id) DO UPDATE SET digest=excluded.digest,
        revoke_passkeys=excluded.revoke_passkeys,
        expires_at=excluded.expires_at,purpose=excluded.purpose,
        issuer_instance_id=excluded.issuer_instance_id,issuer_project_user_id=excluded.issuer_project_user_id",
    )
    .bind(project.id)
    .bind(input.user)
    .bind(digest(&secret))
    .bind(revoke)
    .bind(purpose)
    .bind(instance)
    .bind(user)
    .execute(&mut *tx)
    .await?;
    if revoke {
        invalidate_sessions(&mut tx, project.id, input.user).await?;
        passkeys::invalidate(&mut tx, Some(project.id), input.user, true).await?;
    }
    audit(
        &mut tx,
        Some(project.id),
        actor,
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

const VALID_ISSUER: &str = "(
    r.purpose='admin_emergency' AND u.role='admin' AND EXISTS(
        SELECT FROM console_users c WHERE c.id=r.issuer_instance_id AND c.disabled_at IS NULL)
    OR r.purpose='member_reset' AND EXISTS(
        SELECT FROM project_users a WHERE (a.project_id,a.id)=(r.project_id,r.issuer_project_user_id)
        AND a.role='admin' AND a.disabled_at IS NULL))";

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
    let mut tx = project::authority_transaction(&app, &project, "FOR SHARE").await?;
    let (email, revoke): (String, bool) = sqlx::query_as(
        &format!("SELECT u.email,r.revoke_passkeys FROM project_recoveries r
        JOIN project_users u ON (u.project_id,u.id)=(r.project_id,r.user_id)
        WHERE r.project_id=$1 AND r.digest=$2 AND r.expires_at>clock_timestamp() AND u.disabled_at IS NULL AND {VALID_ISSUER}"),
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
    project::revoke_sessions(tx, project, user).await?;
    mcp::personal_tokens::revoke_member_tokens(tx, project, user).await?;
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
    let mut tx = project::authority_transaction(&app, &project, "FOR UPDATE").await?;
    let (user, revoke): (Uuid, bool) = sqlx::query_as(&format!(
        "SELECT r.user_id,r.revoke_passkeys FROM project_recoveries r
        JOIN project_users u ON (u.project_id,u.id)=(r.project_id,r.user_id)
        WHERE r.project_id=$1 AND r.digest=$2 AND r.expires_at>clock_timestamp()
        AND u.disabled_at IS NULL AND {VALID_ISSUER}"
    ))
    .bind(project.id)
    .bind(&proof)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    if revoke {
        member_management::revoke_issued(&mut tx, project.id, user).await?;
    }
    let consumed = sqlx::query(
        "DELETE FROM project_recoveries WHERE project_id=$1 AND digest=$2 AND expires_at>clock_timestamp()",
    )
    .bind(project.id)
    .bind(proof)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if consumed != 1 {
        return Err(invalid());
    }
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
        AuditActor::project(project.id, user),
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
