use crate::*;
use axum::{extract::Path, routing::post};
use member_management::{Issuer, active_admin_count, invitation_email};

pub(crate) fn router() -> Router<App> {
    Router::new()
        .route("/api/console/projects/{id}/admin-invites", post(invite))
        .route(
            "/api/console/projects/{id}/admin-invites/{invite_id}/revoke",
            post(revoke),
        )
        .route(
            "/api/console/projects/{id}/admin-recoveries",
            post(project_recovery::issue_emergency),
        )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirstAdmin {
    email: String,
    request_id: Uuid,
    duration_days: Option<i32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    email: String,
    request_id: Uuid,
    duration_days: Option<i32>,
    replace_invite_id: Option<Uuid>,
}

pub(crate) async fn pending(tx: &mut Tx<'_>, project: Uuid) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(&format!(
        "SELECT jsonb_build_object('id',i.id,'email',i.email,
        'role',i.role,'purpose',i.purpose,'expires_at',i.expires_at) FROM invites i
        WHERE i.project_id=$1 AND i.issuer_instance_id IS NOT NULL AND {}
        ORDER BY i.expires_at DESC,i.id",
        project::OPEN_INVITE
    ))
    .bind(project)
    .fetch_all(&mut **tx)
    .await?)
}

pub(crate) async fn first_admin(
    tx: &mut Tx<'_>,
    project: &Project,
    actor: Uuid,
    input: Option<FirstAdmin>,
    activated: bool,
) -> Result<Option<Value>> {
    let Some(input) = input else { return Ok(None) };
    let invite = Invite {
        email: input.email,
        request_id: input.request_id,
        duration_days: input.duration_days,
        replace_invite_id: None,
    };
    issue(tx, project, actor, invite, Some(activated)).await
}

async fn invite(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Invite>,
) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _, _) = console::delivery_actor(&mut tx, &headers).await?;
    let project = console::locked_project(&mut tx, id).await?;
    if project.state != "active" {
        return Err(Error::bad("project_not_active"));
    }
    let issued = issue(&mut tx, &project, actor, input, None).await?;
    tx.commit().await?;
    Ok(Json(issued.unwrap_or(json!({"already_issued":true}))))
}

// The caller holds the instance authority lock and the project's exclusive row lock.
// A replay can acknowledge issuance, but the raw link is available only once.
async fn issue(
    tx: &mut Tx<'_>,
    project: &Project,
    actor: Uuid,
    input: Invite,
    activation: Option<bool>,
) -> Result<Option<Value>> {
    let email = invitation_email(&input.email)?;
    let days = input.duration_days.unwrap_or(7);
    if input.request_id.is_nil() || !(1..=30).contains(&days) {
        return Err(Error::bad("invalid_invite_batch"));
    }
    let previous: Option<(String, i32, Option<Uuid>, String)> = sqlx::query_as(
        "SELECT email,days,issuer_instance_id,purpose FROM invites WHERE project_id=$1 AND request_id=$2",
    ).bind(project.id).bind(input.request_id).fetch_optional(&mut **tx).await?;
    if let Some((prior, prior_days, issuer, purpose)) = previous {
        if prior == email
            && prior_days == days
            && issuer == Some(actor)
            && (activation.is_none() || purpose == "bootstrap")
        {
            return Ok(None);
        }
        return Err(Error::conflict("invite_batch_already_sent"));
    }
    if activation == Some(false) {
        return Err(Error::conflict("project_state_changed"));
    }
    let disabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM project_users WHERE project_id=$1 AND email=$2 AND disabled_at IS NOT NULL)",
    ).bind(project.id).bind(&email).fetch_one(&mut **tx).await?;
    if disabled {
        return Err(Error::conflict("invite_member_disabled"));
    }
    let open: Option<(Uuid, String)> = sqlx::query_as(&format!(
        "SELECT i.id,i.role FROM invites i WHERE i.project_id=$1 AND i.email=$2 AND {}",
        project::OPEN_INVITE,
    ))
    .bind(project.id)
    .bind(&email)
    .fetch_optional(&mut **tx)
    .await?;
    match (open, input.replace_invite_id) {
        (Some((id, role)), Some(expected)) if id == expected && role == "member" => {
            sqlx::query(
                "UPDATE invites SET replaced=true,revoked_at=clock_timestamp()
                WHERE project_id=$1 AND id=$2",
            )
            .bind(project.id)
            .bind(id)
            .execute(&mut **tx)
            .await?;
        }
        (Some(_), _) => return Err(Error::conflict("invite_already_pending")),
        (None, Some(_)) => return Err(Error::conflict("invite_status_changed")),
        (None, None) => {}
    }
    let issuer = if active_admin_count(tx, project.id).await? == 0 {
        let pending: bool = sqlx::query_scalar(&format!(
            "SELECT EXISTS(SELECT FROM invites i WHERE i.project_id=$1 AND i.purpose='bootstrap' AND {})",
            project::OPEN_INVITE,
        )).bind(project.id).fetch_one(&mut **tx).await?;
        if pending {
            return Err(Error::conflict("bootstrap_invite_already_pending"));
        }
        Issuer::Bootstrap(actor)
    } else {
        Issuer::Emergency(actor)
    };
    Ok(Some(
        member_management::issue(
            tx,
            project,
            issuer,
            &email,
            &[],
            days,
            Some(input.request_id),
        )
        .await?,
    ))
}

async fn revoke(
    State(app): State<App>,
    headers: HeaderMap,
    Path((project, invite)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = console::instance_actor(&mut tx, &headers, true).await?;
    console::locked_project(&mut tx, project).await?;
    let revoked = sqlx::query(&format!(
        "UPDATE invites i SET revoked_at=clock_timestamp()
        WHERE i.project_id=$1 AND i.id=$2 AND i.issuer_instance_id IS NOT NULL AND {}",
        project::OPEN_INVITE
    ))
    .bind(project)
    .bind(invite)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if revoked != 1 {
        return Err(Error::conflict("invite_status_changed"));
    }
    audit(
        &mut tx,
        Some(project),
        AuditActor::Instance(actor),
        "member.invite_revoked",
        &invite.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn revoke_instance_links(tx: &mut Tx<'_>, actor: Uuid) -> Result<()> {
    sqlx::query("UPDATE invites SET revoked_at=clock_timestamp()
        WHERE issuer_instance_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced")
        .bind(actor).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM project_recoveries WHERE issuer_instance_id=$1")
        .bind(actor)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
