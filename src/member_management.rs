use crate::*;
use axum::{extract::Path, routing::post};
use std::collections::BTreeSet;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/console/projects/{id}/invite", post(create))
        .route("/api/console/projects/{id}/invite/revoke", post(revoke))
        .route("/api/console/projects/{id}/invite/resend", post(resend))
        .route("/api/console/projects/{id}/member/status", post(status))
}

pub(crate) async fn invitations(tx: &mut Tx<'_>, project: Uuid) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object('id',i.id,'email',i.email,'expires_at',i.expires_at,
         'status',CASE WHEN i.consumed_at IS NOT NULL THEN 'accepted' WHEN i.replaced THEN 'replaced'
            WHEN i.revoked_at IS NOT NULL THEN 'revoked' WHEN i.expires_at<=clock_timestamp()
            THEN 'expired' ELSE 'pending' END,
         'groups',ARRAY(SELECT g.name FROM invite_groups ig JOIN project_groups g
            ON (g.project_id,g.id)=(ig.project_id,ig.group_id)
            WHERE (ig.project_id,ig.invite_digest)=(i.project_id,i.digest) ORDER BY g.name))
         FROM invites i WHERE i.project_id=$1 ORDER BY i.expires_at DESC,i.id",
    )
    .bind(project)
    .fetch_all(&mut **tx)
    .await?)
}

#[derive(Deserialize)]
struct Batch {
    email: Option<String>,
    emails: Option<Vec<String>>,
    request_id: Option<Uuid>,
    #[serde(default)]
    group_ids: BTreeSet<Uuid>,
    days: Option<i32>,
}

async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Batch>,
) -> Result<Json<Value>> {
    let (mut tx, actor, project) = console::active_admin(&app, &headers, id, false).await?;
    let (raw, legacy) = match (input.email, input.emails) {
        (Some(email), None) => (vec![email], true),
        (None, Some(emails)) if input.request_id.is_some() => (emails, false),
        _ => return Err(Error::bad("invalid_invite_batch")),
    };
    let days = input.days.unwrap_or(7);
    if raw.is_empty() || raw.len() > 50 || !(1..=30).contains(&days) {
        return Err(Error::bad("invalid_invite_batch"));
    }
    let mut unique = BTreeSet::new();
    let emails: Vec<String> = raw
        .into_iter()
        .map(|raw| {
            let email = invitation_email(&raw)?;
            if !unique.insert(email.clone()) {
                return Err(Error::bad("duplicate_invite_email"));
            }
            Ok(email)
        })
        .collect::<Result<_>>()?;
    if let Some(key) = input.request_id {
        let added =
            sqlx::query("INSERT INTO member_invite_batches VALUES ($1,$2) ON CONFLICT DO NOTHING")
                .bind(id)
                .bind(key)
                .execute(&mut *tx)
                .await?
                .rows_affected();
        if added == 0 {
            return Err(Error::conflict("invite_batch_already_sent"));
        }
    }
    let groups: Vec<_> = input.group_ids.into_iter().collect();
    check_groups(&mut tx, id, &groups).await?;
    check_recipients(&mut tx, id, &emails).await?;
    let mut links = Vec::with_capacity(emails.len());
    for email in emails {
        links.push(issue(&mut tx, &project, actor, &email, &groups, days).await?);
    }
    tx.commit().await?;
    if legacy {
        return Ok(Json(links.remove(0)));
    }
    Ok(Json(json!({"links":links})))
}

// New invitations use the address syntax accepted by the email login field.
fn invitation_email(raw: &str) -> Result<String> {
    let email = security::email(raw)?;
    let invalid = || Error::bad("invalid_email");
    let (local, domain) = email.split_once('@').ok_or_else(invalid)?;
    if !local
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&byte))
        || !domain.split('.').all(|label| {
            let bytes = label.as_bytes();
            !bytes.is_empty()
                && bytes.len() <= 63
                && bytes[0].is_ascii_alphanumeric()
                && bytes[bytes.len() - 1].is_ascii_alphanumeric()
                && bytes
                    .iter()
                    .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        })
    {
        return Err(invalid());
    }
    Ok(email)
}

async fn check_groups(tx: &mut Tx<'_>, project: Uuid, groups: &[Uuid]) -> Result<()> {
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM project_groups WHERE project_id=$1 AND id=ANY($2)",
    )
    .bind(project)
    .bind(groups)
    .fetch_one(&mut **tx)
    .await?;
    if found as usize != groups.len() {
        return Err(Error::missing());
    }
    Ok(())
}

async fn check_recipients(tx: &mut Tx<'_>, project: Uuid, emails: &[String]) -> Result<()> {
    let disabled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM project_users WHERE project_id=$1 AND email=ANY($2) AND disabled_at IS NOT NULL)",
    ).bind(project).bind(emails).fetch_one(&mut **tx).await?;
    if disabled {
        return Err(Error::conflict("invite_member_disabled"));
    }
    let pending: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM invites WHERE project_id=$1 AND email=ANY($2)
        AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced AND expires_at>clock_timestamp())",
    )
    .bind(project)
    .bind(emails)
    .fetch_one(&mut **tx)
    .await?;
    if pending {
        return Err(Error::conflict("invite_already_pending"));
    }
    Ok(())
}

async fn issue(
    tx: &mut Tx<'_>,
    project: &Project,
    actor: Uuid,
    email: &str,
    groups: &[Uuid],
    days: i32,
) -> Result<Value> {
    sqlx::query(
        "UPDATE invites SET replaced=true WHERE project_id=$1 AND email=$2
        AND consumed_at IS NULL AND NOT replaced",
    )
    .bind(project.id)
    .bind(email)
    .execute(&mut **tx)
    .await?;
    let secret = security::token();
    let proof = security::digest(&secret);
    let (id, expires_at): (Uuid, String) = sqlx::query_as(
        "INSERT INTO invites (project_id,digest,email,days,expires_at)
        VALUES ($1,$2,$3,$4,clock_timestamp()+$4*interval '24 hours')
        RETURNING id,to_jsonb(expires_at)#>>'{}'",
    )
    .bind(project.id)
    .bind(&proof)
    .bind(email)
    .bind(days)
    .fetch_one(&mut **tx)
    .await?;
    sqlx::query(
        "INSERT INTO invite_groups (project_id,invite_digest,group_id)
        SELECT $1,$2,id FROM unnest($3::uuid[]) AS selected(id)",
    )
    .bind(project.id)
    .bind(proof)
    .bind(groups)
    .execute(&mut **tx)
    .await?;
    audit(
        tx,
        Some(project.id),
        Some(actor),
        "member.invited",
        &id.to_string(),
    )
    .await?;
    for group in groups {
        audit(
            tx,
            Some(project.id),
            Some(actor),
            "group.invite_selected",
            &format!("{group}/{id}"),
        )
        .await?;
    }
    Ok(
        json!({"email":email,"expires_at":expires_at,"url":format!("{}/invite#token={secret}",project.origin()?)}),
    )
}

#[derive(Deserialize)]
struct InviteId {
    id: Uuid,
}

async fn revoke(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<InviteId>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = console::active_admin(&app, &headers, project, false).await?;
    let revoked: Uuid = sqlx::query_scalar("UPDATE invites SET revoked_at=clock_timestamp()
        WHERE project_id=$1 AND id=$2 AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced
        AND expires_at>clock_timestamp() RETURNING id")
        .bind(project).bind(input.id).fetch_optional(&mut *tx).await?
        .ok_or_else(invite_changed)?;
    audit(
        &mut tx,
        Some(project),
        Some(actor),
        "member.invite_revoked",
        &revoked.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn invite_changed() -> Error {
    Error::conflict("invite_status_changed")
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ResendStatus {
    Pending,
    Expired,
    Revoked,
}

impl ResendStatus {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
        }
    }
}

#[derive(Deserialize)]
struct Resend {
    id: Uuid,
    expected_status: ResendStatus,
}

async fn resend(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Resend>,
) -> Result<Json<Value>> {
    let (mut tx, actor, project) = console::active_admin(&app, &headers, id, false).await?;
    let (email, days, groups): (String, i32, Vec<Uuid>) = sqlx::query_as(
        "SELECT i.email,i.days,ARRAY(SELECT g.group_id FROM invite_groups g
            WHERE (g.project_id,g.invite_digest)=(i.project_id,i.digest))
         FROM invites i WHERE i.project_id=$1 AND i.id=$2 AND i.consumed_at IS NULL AND NOT i.replaced
         AND CASE WHEN i.revoked_at IS NOT NULL THEN 'revoked'
                  WHEN i.expires_at<=clock_timestamp() THEN 'expired' ELSE 'pending' END=$3",
    ).bind(id).bind(input.id).bind(input.expected_status.as_str()).fetch_optional(&mut *tx).await?.ok_or_else(invite_changed)?;
    sqlx::query("UPDATE invites SET revoked_at=COALESCE(revoked_at,clock_timestamp()),replaced=true WHERE project_id=$1 AND id=$2")
        .bind(id).bind(input.id).execute(&mut *tx).await?;
    invitation_email(&email)?;
    check_recipients(&mut tx, id, std::slice::from_ref(&email)).await?;
    let link = issue(&mut tx, &project, actor, &email, &groups, days).await?;
    audit(
        &mut tx,
        Some(id),
        Some(actor),
        "member.invite_resent",
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"links":[link]})))
}

#[derive(Deserialize)]
struct Status {
    id: Uuid,
    disabled: bool,
}

async fn status(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Status>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = console::active_admin(&app, &headers, project, true).await?;
    let old: Option<bool> = sqlx::query_scalar(
        "SELECT disabled_at IS NOT NULL FROM project_users WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(input.id)
    .fetch_optional(&mut *tx)
    .await?;
    let old = old.ok_or_else(Error::missing)?;
    if old == input.disabled {
        return Ok(StatusCode::NO_CONTENT);
    }
    let email: String = sqlx::query_scalar(
        "UPDATE project_users
        SET disabled_at=CASE WHEN $3 THEN clock_timestamp() ELSE NULL END
        WHERE project_id=$1 AND id=$2 RETURNING email",
    )
    .bind(project)
    .bind(input.id)
    .bind(input.disabled)
    .fetch_one(&mut *tx)
    .await?;
    passkeys::invalidate(&mut tx, Some(project), input.id, false).await?;
    if input.disabled {
        project_recovery::invalidate_sessions(&mut tx, project, input.id).await?;
        sqlx::query("DELETE FROM project_recoveries WHERE project_id=$1 AND user_id=$2")
            .bind(project)
            .bind(input.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM authorizations WHERE project_id=$1 AND member_id=$2")
            .bind(project)
            .bind(input.id)
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE invites SET revoked_at=clock_timestamp() WHERE project_id=$1 AND email=$2
            AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced",
        )
        .bind(project)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
    }
    let event = if input.disabled {
        "member.disabled"
    } else {
        "member.enabled"
    };
    audit(
        &mut tx,
        Some(project),
        Some(actor),
        event,
        &format!("{}/{email}", input.id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
