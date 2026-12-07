use crate::{Result, Tx};
use uuid::Uuid;

pub async fn assigned(tx: &mut Tx<'_>, project: Uuid, client: Uuid, user: Uuid) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM website_access_sources
         WHERE project_id=$1 AND client_id=$2 AND user_id=$3)",
    )
    .bind(project)
    .bind(client)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?)
}

// Call after removing a source, while holding the exclusive project lock.
// Deleting records here prevents old credentials from reviving after re-grant.
pub async fn revoke_lost(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Option<Uuid>,
    users: Option<&[Uuid]>,
) -> Result<()> {
    if users.is_some_and(<[Uuid]>::is_empty) {
        return Ok(());
    }

    for (table, member) in [
        ("authorizations", "member_id"),
        ("authorization_codes", "user_id"),
        ("access_tokens", "user_id"),
        ("website_consents", "user_id"),
    ] {
        let users_predicate = if users.is_some() {
            format!("c.{member}=ANY($3)")
        } else {
            "$3::uuid[] IS NULL".into()
        };
        sqlx::query(&format!(
            "DELETE FROM {table} c WHERE c.project_id=$1
            AND c.{member} IS NOT NULL AND ($2::uuid IS NULL OR c.client_id=$2)
            AND {users_predicate}
            AND NOT EXISTS (SELECT 1 FROM website_access_sources w
                WHERE (w.project_id,w.client_id,w.user_id)=(c.project_id,c.client_id,c.{member}))"
        ))
        .bind(project)
        .bind(client)
        .bind(users)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

pub(crate) async fn disconnect(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    user: Option<Uuid>,
) -> Result<bool> {
    let mut consent_removed = false;
    for (table, member) in [
        ("website_consents", "user_id"),
        ("authorizations", "member_id"),
        ("authorization_codes", "user_id"),
        ("access_tokens", "user_id"),
    ] {
        let removed = sqlx::query(&format!(
            "DELETE FROM {table} WHERE project_id=$1 AND client_id=$2
            AND ($3::uuid IS NULL OR {member}=$3)"
        ))
        .bind(project)
        .bind(client)
        .bind(user)
        .execute(&mut **tx)
        .await?
        .rows_affected();
        if table == "website_consents" {
            consent_removed = removed > 0;
        }
    }
    Ok(consent_removed)
}
