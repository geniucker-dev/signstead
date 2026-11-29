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
    user: Option<Uuid>,
) -> Result<()> {
    for statement in [
        "DELETE FROM authorization_codes c WHERE c.project_id=$1
         AND ($2::uuid IS NULL OR c.client_id=$2) AND ($3::uuid IS NULL OR c.user_id=$3)
         AND NOT EXISTS (SELECT 1 FROM website_access_sources w
             WHERE (w.project_id,w.client_id,w.user_id)=(c.project_id,c.client_id,c.user_id))",
        "DELETE FROM access_tokens t WHERE t.project_id=$1
         AND ($2::uuid IS NULL OR t.client_id=$2) AND ($3::uuid IS NULL OR t.user_id=$3)
         AND NOT EXISTS (SELECT 1 FROM website_access_sources w
             WHERE (w.project_id,w.client_id,w.user_id)=(t.project_id,t.client_id,t.user_id))",
    ] {
        sqlx::query(statement)
            .bind(project)
            .bind(client)
            .bind(user)
            .execute(&mut **tx)
            .await?;
    }
    Ok(())
}
