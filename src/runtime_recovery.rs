use crate::*;

// Include both sides of the runtime foreign keys. RESTRICT keeps a new
// dependency from silently adding a table to the restore cleanup.
const TRANSIENT: &[&str] = &[
    "bootstrap",
    "console_sessions",
    "console_recoveries",
    "project_sessions",
    "project_recoveries",
    "passkey_ceremonies",
    "authorizations",
    "authorization_codes",
    "access_tokens",
    "website_consents",
    "mcp_requests",
    "mcp_grants",
    "mcp_codes",
    "mcp_tokens",
    "mcp_refresh_families",
    "mcp_refresh_tokens",
];

pub(crate) async fn revoke(db: &PgPool) -> Result<Value> {
    let mut tx = db.begin().await?;
    let tables = TRANSIENT.join(", ");
    // Operate on a stopped, isolated instance. Fail promptly if a transaction
    // is still using these tables, and serialize the check, changes and audit.
    sqlx::query(&format!(
        "LOCK TABLE projects, invites, console_invites, oauth_clients, client_redirect_uris, client_resource_access, client_resource_scopes, website_grants, website_group_grants, mcp_personal_tokens, {tables} IN ACCESS EXCLUSIVE MODE NOWAIT"
    ))
    .execute(&mut *tx)
    .await
    .map_err(|error| {
        if error
            .as_database_error()
            .and_then(|db| db.code())
            .as_deref()
            == Some("55P03")
        {
            Error::conflict("runtime_revocation_lock_busy")
        } else {
            error.into()
        }
    })?;
    let populated = TRANSIENT
        .iter()
        .map(|table| format!("EXISTS (SELECT 1 FROM {table})"))
        .collect::<Vec<_>>()
        .join(" OR ");
    let has_runtime: bool = sqlx::query_scalar(&format!("SELECT {populated}"))
        .fetch_one(&mut *tx)
        .await?;
    if has_runtime {
        sqlx::query(&format!("TRUNCATE TABLE {tables} RESTRICT"))
            .execute(&mut *tx)
            .await?;
    }
    let members = sqlx::query(
        "UPDATE invites SET revoked_at=clock_timestamp()
         WHERE consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced
           AND expires_at>clock_timestamp()",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let administrators = sqlx::query(
        "UPDATE console_invites SET revoked_at=clock_timestamp()
         WHERE consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()",
    )
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let domains = console::invalidate_pending_domain_checks(&mut tx).await?;
    let clients = sqlx::query("DELETE FROM oauth_clients WHERE dynamic AND NOT dynamic_approved")
        .execute(&mut *tx)
        .await?
        .rows_affected();
    let personal_tokens = mcp::personal_tokens::revoke_all(&mut tx).await?;
    let changed = personal_tokens > 0
        || has_runtime
        || members > 0
        || administrators > 0
        || domains > 0
        || clients > 0;
    if changed {
        audit(
            &mut tx,
            None,
            AuditActor::System,
            "recovery.runtime_revoked",
            "instance",
        )
        .await?;
    }
    tx.commit().await?;
    Ok(json!({
        "changed":changed,
        "member_invites_revoked":members,
        "administrator_invites_revoked":administrators,
    }))
}
