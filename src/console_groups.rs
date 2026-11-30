use super::*;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/console/projects/{id}/groups", post(create))
        .route(
            "/api/console/projects/{id}/groups/{group}/rename",
            post(rename),
        )
        .route(
            "/api/console/projects/{id}/groups/{group}/delete",
            post(delete),
        )
        .route(
            "/api/console/projects/{id}/groups/{group}/membership",
            post(membership),
        )
        .route(
            "/api/console/projects/{id}/groups/{group}/grant",
            post(grant),
        )
}

#[derive(Deserialize)]
struct Name {
    name: String,
}

async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Name>,
) -> Result<StatusCode> {
    let name = label(&input.name)?;
    let (mut tx, actor, _) = active_admin(&app, &headers, id, false).await?;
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
        Some(actor),
        "group.created",
        &format!("{group}/{name}"),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn rename(
    State(app): State<App>,
    headers: HeaderMap,
    Path((id, group)): Path<(Uuid, Uuid)>,
    Json(input): Json<Name>,
) -> Result<StatusCode> {
    let name = label(&input.name)?;
    let (mut tx, actor, _) = active_admin(&app, &headers, id, false).await?;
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
        Some(actor),
        "group.renamed",
        &format!("{group}/{name}"),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete(
    State(app): State<App>,
    headers: HeaderMap,
    Path((id, group)): Path<(Uuid, Uuid)>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, id, false).await?;
    let cancelled: Vec<String> = sqlx::query_scalar(
        "UPDATE invites i SET revoked_at=COALESCE(i.revoked_at,clock_timestamp()),replaced=true FROM invite_groups g
         WHERE i.project_id=$1 AND g.project_id=i.project_id AND g.invite_digest=i.digest
         AND g.group_id=$2 AND i.consumed_at IS NULL AND NOT i.replaced RETURNING i.email",
    )
    .bind(id)
    .bind(group)
    .fetch_all(&mut *tx)
    .await?;
    let name: String = sqlx::query_scalar(
        "DELETE FROM project_groups WHERE project_id=$1 AND id=$2 RETURNING name",
    )
    .bind(id)
    .bind(group)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    for email in cancelled {
        audit(
            &mut tx,
            Some(id),
            Some(actor),
            "member.invite_cancelled_by_group",
            &format!("{group}/{email}"),
        )
        .await?;
    }
    website_access::revoke_lost(&mut tx, id, None, None).await?;
    mcp::narrow(&mut tx, id).await?;
    audit(
        &mut tx,
        Some(id),
        Some(actor),
        "group.deleted",
        &format!("{group}/{name}"),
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
    Path((id, group)): Path<(Uuid, Uuid)>,
    Json(input): Json<Membership>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, id, false).await?;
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
            website_access::revoke_lost(&mut tx, id, None, Some(user)).await?;
            mcp::narrow(&mut tx, id).await?;
        }
        audit(
            &mut tx,
            Some(id),
            Some(actor),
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
    Path((id, group)): Path<(Uuid, Uuid)>,
    Json(input): Json<Grant>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, id, false).await?;
    let client = input.client_id;
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM project_groups g
        JOIN clients c USING (project_id) WHERE g.project_id=$1 AND g.id=$2 AND c.id=$3)",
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
            Some(actor),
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
