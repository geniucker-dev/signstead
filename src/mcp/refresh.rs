use super::*;

async fn persist(
    tx: &mut Tx<'_>,
    project: Uuid,
    grant: Uuid,
    previous: Option<&[u8]>,
) -> Result<String> {
    let next = token();
    sqlx::query("INSERT INTO mcp_refresh_tokens (project_id,digest,grant_id,previous_digest) VALUES ($1,$2,$3,$4)")
        .bind(project).bind(digest(&next)).bind(grant).bind(previous).execute(&mut **tx).await?;
    Ok(next)
}

pub(super) async fn start(
    tx: &mut Tx<'_>,
    project: Uuid,
    grant: Uuid,
    oidc_scopes: &[String],
) -> Result<String> {
    sqlx::query(
        "INSERT INTO mcp_refresh_families (project_id,grant_id,oidc_scopes) VALUES ($1,$2,$3)",
    )
    .bind(project)
    .bind(grant)
    .bind(oidc_scopes)
    .execute(&mut **tx)
    .await?;
    persist(tx, project, grant, None).await
}

#[derive(sqlx::FromRow)]
struct Family {
    grant_id: Uuid,
    user_id: Uuid,
    scopes: Vec<String>,
    oidc_scopes: Vec<String>,
}

pub(super) async fn rotate(
    app: &App,
    mut tx: Tx<'_>,
    project: &Project,
    client: Uuid,
    resource: &ResourceTarget,
    input: &oidc::Exchange,
) -> Result<Response> {
    if input.code.is_some() || input.redirect_uri.is_some() || input.code_verifier.is_some() {
        return Err(Error::bad("invalid_request"));
    }
    let supplied = input
        .refresh_token
        .as_deref()
        .ok_or_else(|| Error::bad("invalid_request"))?;
    let invalid = || Error::bad("invalid_grant");
    if supplied.len() != 43 || !oidc::pkce(supplied) {
        return Err(invalid());
    }
    let proof = digest(supplied);
    let project_id = project.id;
    let family: Family = sqlx::query_as(
        "SELECT f.grant_id,g.user_id,g.scopes,f.oidc_scopes
         FROM mcp_grants g JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=(g.project_id,g.id)
         WHERE g.project_id=$1 AND g.id=(
             SELECT grant_id FROM mcp_refresh_tokens WHERE project_id=$1 AND digest=$2)
           AND g.client_id=$3 AND g.resource_id=$4 AND g.offline_approved
           AND f.expires_at>clock_timestamp() FOR UPDATE OF g,f",
    )
    .bind(project_id)
    .bind(&proof)
    .bind(client)
    .bind(resource.id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    // Use a fresh statement snapshot after the parent locks. A waiter must
    // observe the token spent by the transaction that released those locks.
    let used: bool = sqlx::query_scalar(
        "SELECT t.used_at IS NOT NULL FROM mcp_refresh_tokens t
         JOIN mcp_refresh_families f USING (project_id,grant_id)
         WHERE t.project_id=$1 AND t.grant_id=$2 AND t.digest=$3
           AND f.expires_at>clock_timestamp() FOR UPDATE OF t",
    )
    .bind(project_id)
    .bind(family.grant_id)
    .bind(&proof)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    if used {
        remove(
            &mut tx,
            project_id,
            family.grant_id,
            family.user_id,
            "mcp.refresh_replay_revoked",
        )
        .await?;
        tx.commit().await?;
        return Err(invalid());
    }
    let mut current = eligible(
        &mut tx,
        project_id,
        client,
        resource.id,
        family.user_id,
        &family.scopes,
    )
    .await?;
    if current.is_empty() {
        return Err(invalid());
    }
    if let Some(raw) = &input.scope {
        let invalid_scope = || Error::bad("invalid_scope");
        let tokens = scope_tokens(raw).ok_or_else(invalid_scope)?;
        let (_, identity, operations) = partition_scopes(tokens);
        if !identity.is_empty()
            && (identity[0] != "openid"
                || operations.is_empty()
                || !identity
                    .iter()
                    .all(|scope| family.oidc_scopes.contains(scope)))
        {
            return Err(invalid_scope());
        }
        if !operations.is_empty() {
            let requested = operation_scopes(operations).ok_or_else(invalid_scope)?;
            if !requested.iter().all(|scope| current.contains(scope)) {
                return Err(invalid_scope());
            }
            current = requested;
        }
    }
    sqlx::query(
        "UPDATE mcp_refresh_tokens SET used_at=clock_timestamp() WHERE project_id=$1 AND digest=$2",
    )
    .bind(project_id)
    .bind(&proof)
    .execute(&mut *tx)
    .await?;
    let next = persist(&mut tx, project_id, family.grant_id, Some(&proof)).await?;
    let response = AccessGrant {
        id: family.grant_id,
        client,
        user: family.user_id,
        resource,
        scopes: &current,
    }
    .issue(&mut tx, app, project, Some(next), None)
    .await?;
    audit(
        &mut tx,
        Some(project_id),
        AuditActor::project(project_id, family.user_id),
        "mcp.token_refreshed",
        &family.grant_id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(response)
}

async fn remove(
    tx: &mut Tx<'_>,
    project: Uuid,
    grant: Uuid,
    user: Uuid,
    action: &str,
) -> Result<()> {
    sqlx::query("DELETE FROM mcp_grants WHERE project_id=$1 AND id=$2")
        .bind(project)
        .bind(grant)
        .execute(&mut **tx)
        .await?;
    audit(
        tx,
        Some(project),
        AuditActor::project(project, user),
        action,
        &grant.to_string(),
    )
    .await
}

pub(super) async fn revoke(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    supplied: &str,
) -> Result<bool> {
    let binding: Option<(Uuid, Uuid)> = sqlx::query_as(
        "SELECT g.id,g.user_id FROM mcp_refresh_tokens t JOIN mcp_grants g
         ON (g.project_id,g.id)=(t.project_id,t.grant_id)
         WHERE t.project_id=$1 AND t.digest=$2 AND g.client_id=$3 FOR UPDATE OF g",
    )
    .bind(project)
    .bind(digest(supplied))
    .bind(client)
    .fetch_optional(&mut **tx)
    .await?;
    if let Some((grant, user)) = binding {
        remove(tx, project, grant, user, "mcp.refresh_revoked").await?;
    }
    Ok(binding.is_some())
}
