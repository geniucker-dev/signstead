use crate::*;
use axum::{Extension, extract::Path, routing::post};
use console::label;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/project/admin/groups", post(create))
        .route("/api/project/admin/groups/{group}/rename", post(rename))
        .route("/api/project/admin/groups/{group}/delete", post(delete))
        .route(
            "/api/project/admin/groups/{group}/membership",
            post(membership),
        )
        .route("/api/project/admin/groups/{group}/grant", post(grant))
}

#[derive(Deserialize)]
struct Name {
    name: String,
}

async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Name>,
) -> Result<StatusCode> {
    let name = label(&input.name)?;
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let id = row.id;
    let group = Uuid::new_v4();
    sqlx::query("INSERT INTO project_groups (project_id,id,name) VALUES ($1,$2,$3)")
        .bind(id)
        .bind(group)
        .bind(name)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        Some(id),
        actor.audit(id),
        "group.created",
        &group.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rename(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(group): Path<Uuid>,
    Json(input): Json<Name>,
) -> Result<StatusCode> {
    let name = label(&input.name)?;
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let id = row.id;
    let updated = sqlx::query("UPDATE project_groups SET name=$3 WHERE project_id=$1 AND id=$2")
        .bind(id)
        .bind(group)
        .bind(name)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if updated == 0 {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        Some(id),
        actor.audit(id),
        "group.renamed",
        &group.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(group): Path<Uuid>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let id = row.id;
    let cancelled: Vec<Uuid> = sqlx::query_scalar(
        "UPDATE invites i SET revoked_at=COALESCE(i.revoked_at,clock_timestamp()),replaced=true FROM invite_groups g
         WHERE i.project_id=$1 AND g.project_id=i.project_id AND g.invite_digest=i.digest
         AND g.group_id=$2 AND i.consumed_at IS NULL AND NOT i.replaced RETURNING i.id",
    )
    .bind(id)
    .bind(group)
    .fetch_all(&mut *tx)
    .await?;
    let members = members(&mut tx, id, group).await?;
    sqlx::query_scalar::<_, Uuid>(
        "DELETE FROM project_groups WHERE project_id=$1 AND id=$2 RETURNING id",
    )
    .bind(id)
    .bind(group)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    for invite in cancelled {
        audit(
            &mut tx,
            Some(id),
            actor.audit(id),
            "member.invite_cancelled_by_group",
            &format!("{group}/{invite}"),
        )
        .await?;
    }
    website_access::revoke_lost(&mut tx, id, None, Some(&members)).await?;
    mcp::narrow(
        &mut tx,
        id,
        mcp::NarrowTarget::Users {
            ids: &members,
            resource: None,
        },
    )
    .await?;
    audit(
        &mut tx,
        Some(id),
        actor.audit(id),
        "group.deleted",
        &group.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Membership {
    user_id: Uuid,
    allow: bool,
}

async fn membership(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(group): Path<Uuid>,
    Json(input): Json<Membership>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let id = row.id;
    let user = input.user_id;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM project_groups g
        JOIN project_users u USING (project_id) WHERE g.project_id=$1 AND g.id=$2 AND u.id=$3)",
    )
    .bind(id)
    .bind(group)
    .bind(user)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(Error::missing());
    }
    let statement = if input.allow {
        "INSERT INTO group_members (project_id,group_id,user_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM group_members WHERE project_id=$1 AND group_id=$2 AND user_id=$3"
    };
    let changed = sqlx::query(statement)
        .bind(id)
        .bind(group)
        .bind(user)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if changed > 0 {
        if !input.allow {
            website_access::revoke_lost(&mut tx, id, None, Some(&[user])).await?;
            mcp::narrow(
                &mut tx,
                id,
                mcp::NarrowTarget::Users {
                    ids: &[user],
                    resource: None,
                },
            )
            .await?;
        }
        audit(
            &mut tx,
            Some(id),
            actor.audit(id),
            if input.allow {
                "group.member_added"
            } else {
                "group.member_removed"
            },
            &format!("{group}/{user}"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Grant {
    client_id: Uuid,
    allow: bool,
}

async fn grant(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(group): Path<Uuid>,
    Json(input): Json<Grant>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let id = row.id;
    let client = input.client_id;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM project_groups g
        JOIN oauth_clients c USING (project_id) WHERE g.project_id=$1 AND g.id=$2 AND c.id=$3 AND c.oidc_enabled)",
    )
    .bind(id)
    .bind(group)
    .bind(client)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(Error::missing());
    }
    let statement = if input.allow {
        "INSERT INTO website_group_grants (project_id,group_id,client_id) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING"
    } else {
        "DELETE FROM website_group_grants WHERE project_id=$1 AND group_id=$2 AND client_id=$3"
    };
    let changed = sqlx::query(statement)
        .bind(id)
        .bind(group)
        .bind(client)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if changed > 0 {
        if !input.allow {
            website_access::revoke_lost(&mut tx, id, Some(client), None).await?;
        }
        audit(
            &mut tx,
            Some(id),
            actor.audit(id),
            if input.allow {
                "website.group_assigned"
            } else {
                "website.group_unassigned"
            },
            &format!("{client}/{group}"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn members(tx: &mut Tx<'_>, project: Uuid, group: Uuid) -> Result<Vec<Uuid>> {
    Ok(sqlx::query_scalar(
        "SELECT user_id FROM group_members WHERE project_id=$1 AND group_id=$2 ORDER BY user_id",
    )
    .bind(project)
    .bind(group)
    .fetch_all(&mut **tx)
    .await?)
}
