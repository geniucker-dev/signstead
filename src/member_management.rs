use crate::*;
use axum::{Extension, routing::post};
use std::collections::BTreeSet;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/project/admin/invite", post(create))
        .route("/api/project/admin/invite/revoke", post(revoke))
        .route("/api/project/admin/invite/resend", post(resend))
        .route("/api/project/admin/member/status", post(status))
        .route("/api/project/admin/member/role", post(change_role))
}

pub(crate) async fn invitations(tx: &mut Tx<'_>, project: Uuid) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(
        "WITH recent AS (
           SELECT id,email,digest,expires_at,role,purpose,consumed_at,replaced,revoked_at
           FROM invites WHERE project_id=$1
             AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced AND expires_at>statement_timestamp()
           UNION ALL
           (
             SELECT id,email,digest,expires_at,role,purpose,consumed_at,replaced,revoked_at
             FROM invites WHERE project_id=$1
               AND NOT (consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced AND expires_at>statement_timestamp())
             ORDER BY expires_at DESC,id LIMIT 200
           )
         )
         SELECT jsonb_build_object('id',i.id,'email',i.email,'expires_at',i.expires_at,'role',i.role,'purpose',i.purpose,
         'status',CASE WHEN i.consumed_at IS NOT NULL THEN 'accepted' WHEN i.replaced THEN 'replaced'
            WHEN i.revoked_at IS NOT NULL THEN 'revoked' WHEN i.expires_at<=statement_timestamp()
            THEN 'expired' ELSE 'pending' END,
         'groups',ARRAY(SELECT g.name FROM invite_groups ig JOIN project_groups g
            ON (g.project_id,g.id)=(ig.project_id,ig.group_id)
            WHERE (ig.project_id,ig.invite_digest)=($1,i.digest) ORDER BY g.name))
         FROM recent i ORDER BY i.expires_at DESC,i.id",
    )
    .bind(project)
    .fetch_all(&mut **tx)
    .await?)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Batch {
    #[serde(default)]
    emails: Vec<String>,
    request_id: Option<Uuid>,
    #[serde(default)]
    group_ids: BTreeSet<Uuid>,
    #[serde(alias = "duration_days")]
    days: Option<i32>,
    #[serde(default)]
    role: Role,
}

async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(project): Extension<Project>,
    Json(input): Json<Batch>,
) -> Result<Json<Value>> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &project).await?;
    actor.require_delivery(&headers)?;
    let id = project.id;
    let Some(request_id) = input.request_id else {
        return Err(Error::bad("invalid_invite_batch"));
    };
    let days = input.days.unwrap_or(7);
    if input.emails.is_empty() || input.emails.len() > 50 || !(1..=30).contains(&days) {
        return Err(Error::bad("invalid_invite_batch"));
    }
    let mut unique = BTreeSet::new();
    let emails: Vec<String> = input
        .emails
        .into_iter()
        .map(|raw| {
            let email = invitation_email(&raw)?;
            if !unique.insert(email.clone()) {
                return Err(Error::bad("duplicate_invite_email"));
            }
            Ok(email)
        })
        .collect::<Result<_>>()?;
    let added =
        sqlx::query("INSERT INTO member_invite_batches VALUES ($1,$2) ON CONFLICT DO NOTHING")
            .bind(id)
            .bind(request_id)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if added == 0 {
        return Err(Error::conflict("invite_batch_already_sent"));
    }
    let groups: Vec<_> = input.group_ids.into_iter().collect();
    check_groups(&mut tx, id, &groups).await?;
    check_recipients(&mut tx, id, &emails).await?;
    let mut links = Vec::with_capacity(emails.len());
    for email in emails {
        links.push(
            issue(
                &mut tx,
                &project,
                role_issuer(actor.user, input.role),
                &email,
                &groups,
                days,
                None,
            )
            .await?,
        );
    }
    tx.commit().await?;
    Ok(Json(json!({"links":links})))
}

// New invitations use the address syntax accepted by the email login field.
pub(crate) fn invitation_email(raw: &str) -> Result<String> {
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

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Role {
    #[default]
    Member,
    Admin,
}

impl Role {
    fn name(self) -> &'static str {
        match self {
            Self::Member => "member",
            Self::Admin => "admin",
        }
    }
}

pub(crate) enum Issuer {
    Member(Uuid),
    Coadmin(Uuid),
    Bootstrap(Uuid),
    Emergency(Uuid),
}

fn role_issuer(user: Uuid, role: Role) -> Issuer {
    match role {
        Role::Member => Issuer::Member(user),
        Role::Admin => Issuer::Coadmin(user),
    }
}

pub(crate) async fn issue(
    tx: &mut Tx<'_>,
    project: &Project,
    issuer: Issuer,
    email: &str,
    groups: &[Uuid],
    days: i32,
    request_id: Option<Uuid>,
) -> Result<Value> {
    let (role, purpose, instance, user) = match &issuer {
        Issuer::Member(user) => ("member", "member", None, Some(user)),
        Issuer::Coadmin(user) => ("admin", "coadmin", None, Some(user)),
        Issuer::Bootstrap(user) => ("admin", "bootstrap", Some(user), None),
        Issuer::Emergency(user) => ("admin", "emergency", Some(user), None),
    };
    let actor = match issuer {
        Issuer::Member(user) | Issuer::Coadmin(user) => AuditActor::project(project.id, user),
        Issuer::Bootstrap(user) | Issuer::Emergency(user) => AuditActor::Instance(user),
    };
    let secret = security::token();
    let proof = security::digest(&secret);
    let (id, expires_at): (Uuid, String) = sqlx::query_as(
        "INSERT INTO invites (project_id,digest,email,days,expires_at,role,purpose,issuer_instance_id,issuer_project_user_id,request_id)
        VALUES ($1,$2,$3,$4,clock_timestamp()+$4*interval '24 hours',$5,$6,$7,$8,$9)
        RETURNING id,to_jsonb(expires_at)#>>'{}'",
    )
    .bind(project.id)
    .bind(&proof)
    .bind(email)
    .bind(days)
    .bind(role).bind(purpose).bind(instance).bind(user).bind(request_id)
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
        actor,
        "member.invited",
        &id.to_string(),
    )
    .await?;
    for group in groups {
        audit(
            tx,
            Some(project.id),
            actor,
            "group.invite_selected",
            &format!("{group}/{id}"),
        )
        .await?;
    }
    Ok(
        json!({"id":id,"email":email,"role":role,"expires_at":expires_at,"url":format!("{}/invite#token={secret}",project.origin()?)}),
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InviteId {
    id: Uuid,
}

async fn revoke(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<InviteId>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    let revoked: Uuid = sqlx::query_scalar("UPDATE invites SET revoked_at=clock_timestamp()
        WHERE project_id=$1 AND id=$2 AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced
        AND expires_at>clock_timestamp() AND issuer_instance_id IS NULL RETURNING id")
        .bind(project).bind(input.id).fetch_optional(&mut *tx).await?
        .ok_or_else(invite_changed)?;
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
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
#[serde(deny_unknown_fields)]
struct Resend {
    id: Uuid,
    expected_status: ResendStatus,
}

async fn resend(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(project): Extension<Project>,
    Json(input): Json<Resend>,
) -> Result<Json<Value>> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &project).await?;
    actor.require_delivery(&headers)?;
    let id = project.id;
    let (email, days, role, groups): (String, i32, String, Vec<Uuid>) = sqlx::query_as(
        "SELECT i.email,i.days,i.role,ARRAY(SELECT g.group_id FROM invite_groups g
            WHERE (g.project_id,g.invite_digest)=(i.project_id,i.digest))
         FROM invites i WHERE i.project_id=$1 AND i.id=$2 AND i.consumed_at IS NULL AND NOT i.replaced AND i.issuer_instance_id IS NULL
         AND CASE WHEN i.revoked_at IS NOT NULL THEN 'revoked'
                  WHEN i.expires_at<=clock_timestamp() THEN 'expired' ELSE 'pending' END=$3",
    ).bind(id).bind(input.id).bind(input.expected_status.as_str()).fetch_optional(&mut *tx).await?.ok_or_else(invite_changed)?;
    sqlx::query("UPDATE invites SET revoked_at=COALESCE(revoked_at,clock_timestamp()),replaced=true WHERE project_id=$1 AND id=$2")
        .bind(id).bind(input.id).execute(&mut *tx).await?;
    invitation_email(&email)?;
    check_recipients(&mut tx, id, std::slice::from_ref(&email)).await?;
    let role = if role == "admin" {
        Role::Admin
    } else {
        Role::Member
    };
    let link = issue(
        &mut tx,
        &project,
        role_issuer(actor.user, role),
        &email,
        &groups,
        days,
        None,
    )
    .await?;
    audit(
        &mut tx,
        Some(id),
        actor.audit(id),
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
    Extension(row): Extension<Project>,
    Json(input): Json<Status>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write_with_authority(&app, &headers, &row).await?;
    let project = row.id;
    if input.id == actor.user && input.disabled {
        return Err(Error::conflict("cannot_disable_self"));
    }
    let old: Option<(bool, String)> = sqlx::query_as(
        "SELECT disabled_at IS NOT NULL,role FROM project_users WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(input.id)
    .fetch_optional(&mut *tx)
    .await?;
    let (old, role) = old.ok_or_else(Error::missing)?;
    if old == input.disabled {
        return Ok(StatusCode::NO_CONTENT);
    }
    if input.disabled && role == "admin" {
        protect_last_admin(&mut tx, project).await?;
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
        sqlx::query(
            "UPDATE invites SET revoked_at=clock_timestamp() WHERE project_id=$1 AND email=$2
            AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced",
        )
        .bind(project)
        .bind(&email)
        .execute(&mut *tx)
        .await?;
        revoke_issued(&mut tx, project, input.id).await?;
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
    }
    if !input.disabled && role == "admin" {
        revoke_bootstrap(&mut tx, project).await?;
    }
    let event = if input.disabled {
        "member.disabled"
    } else {
        "member.enabled"
    };
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        event,
        &format!("{}/{email}", input.id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn active_admin_count(tx: &mut Tx<'_>, project: Uuid) -> Result<i64> {
    Ok(sqlx::query_scalar(
        "SELECT count(*) FROM project_users
        WHERE project_id=$1 AND role='admin' AND disabled_at IS NULL",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await?)
}

async fn protect_last_admin(tx: &mut Tx<'_>, project: Uuid) -> Result<()> {
    if active_admin_count(tx, project).await? <= 1 {
        return Err(Error::conflict("last_project_admin"));
    }
    Ok(())
}

pub(crate) async fn revoke_bootstrap(tx: &mut Tx<'_>, project: Uuid) -> Result<()> {
    sqlx::query(
        "UPDATE invites SET revoked_at=clock_timestamp()
        WHERE project_id=$1 AND purpose='bootstrap' AND consumed_at IS NULL
        AND revoked_at IS NULL AND NOT replaced",
    )
    .bind(project)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

// Revoke invitations before deleting recoveries, as instance revocation does.
pub(crate) async fn revoke_issued(tx: &mut Tx<'_>, project: Uuid, user: Uuid) -> Result<()> {
    sqlx::query(
        "UPDATE invites SET revoked_at=clock_timestamp()
        WHERE project_id=$1 AND issuer_project_user_id=$2 AND consumed_at IS NULL
        AND revoked_at IS NULL AND NOT replaced",
    )
    .bind(project)
    .bind(user)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM project_recoveries WHERE project_id=$1 AND issuer_project_user_id=$2")
        .bind(project)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleChange {
    id: Uuid,
    role: Role,
    expected_role: Role,
}

async fn change_role(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<RoleChange>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write_with_authority(&app, &headers, &project).await?;
    let (email, role, enabled): (String, String, bool) = sqlx::query_as(
        "SELECT email,role,disabled_at IS NULL FROM project_users WHERE project_id=$1 AND id=$2",
    )
    .bind(project.id)
    .bind(input.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    if role != input.expected_role.name() {
        return Err(Error::conflict("member_role_changed"));
    }
    if input.role == input.expected_role {
        return Ok(StatusCode::NO_CONTENT);
    }
    if input.role == Role::Member && enabled {
        protect_last_admin(&mut tx, project.id).await?;
    }
    sqlx::query("UPDATE project_users SET role=$3 WHERE project_id=$1 AND id=$2")
        .bind(project.id)
        .bind(input.id)
        .bind(input.role.name())
        .execute(&mut *tx)
        .await?;
    crate::project::revoke_sessions(&mut tx, project.id, input.id).await?;
    passkeys::invalidate(&mut tx, Some(project.id), input.id, false).await?;
    if input.role == Role::Member {
        sqlx::query(
            "UPDATE invites SET revoked_at=clock_timestamp()
            WHERE project_id=$1 AND email=$2 AND role='admin'
            AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced",
        )
        .bind(project.id)
        .bind(email)
        .execute(&mut *tx)
        .await?;
        revoke_issued(&mut tx, project.id, input.id).await?;
    } else if enabled {
        revoke_bootstrap(&mut tx, project.id).await?;
    }
    // An issued password reset must be reconsidered after any authority change.
    sqlx::query("DELETE FROM project_recoveries WHERE project_id=$1 AND user_id=$2")
        .bind(project.id)
        .bind(input.id)
        .execute(&mut *tx)
        .await?;
    let action = if input.role == Role::Admin {
        "member.promoted"
    } else {
        "member.demoted"
    };
    audit(
        &mut tx,
        Some(project.id),
        actor.audit(project.id),
        action,
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
