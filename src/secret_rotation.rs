use crate::*;
use axum::Extension;
use security::{digest, equal, token};

#[derive(sqlx::FromRow)]
pub(crate) struct SecretDigests {
    pub secret_digest: Option<Vec<u8>>,
    pub previous_secret_digest: Option<Vec<u8>>,
}

impl SecretDigests {
    pub fn matches(&self, secret: &str) -> bool {
        let proof = digest(secret);
        let current = self
            .secret_digest
            .as_ref()
            .is_some_and(|expected| equal(expected, &proof));
        let previous = self
            .previous_secret_digest
            .as_ref()
            .is_some_and(|expected| equal(expected, &proof));
        current | previous
    }

    pub fn authenticates(&self, secret: Option<&str>) -> bool {
        match secret {
            Some(value) => self.matches(value),
            None => self.secret_digest.is_none() && self.previous_secret_digest.is_none(),
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Kind {
    Website,
    McpClient,
    McpResource,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Rotate,
    ReplaceNew,
    RevokePrevious,
}

#[derive(Deserialize)]
pub(crate) struct Change {
    kind: Kind,
    id: Uuid,
    revision: Uuid,
    operation: Operation,
}

pub(crate) async fn change(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Change>,
) -> Result<Response> {
    // Runtime authentication also locks the project, so a completed revocation
    // separates requests using the old credential from subsequent requests.
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    if !matches!(input.operation, Operation::RevokePrevious) {
        actor.require_delivery(&headers)?;
    }
    let (table, kind, capability) = match input.kind {
        Kind::Website => ("oauth_clients", "website", "AND oidc_enabled"),
        Kind::McpClient => (
            "oauth_clients",
            "mcp-client",
            "AND NOT oidc_enabled AND (NOT dynamic OR dynamic_approved)",
        ),
        Kind::McpResource => ("api_resources", "mcp-resource", ""),
    };
    let method_column = if matches!(input.kind, Kind::McpResource) {
        "NULL::text"
    } else {
        "token_auth_method"
    };
    let (revision, has_previous, overlapping, method): (Uuid, bool, bool, Option<String>) =
        sqlx::query_as(&format!(
            "SELECT COALESCE(secret_revision,id),previous_secret_digest IS NOT NULL,
         COALESCE(previous_secret_expires_at > clock_timestamp(),false),{method_column}
         FROM {table} WHERE project_id=$1 AND id=$2 AND secret_digest IS NOT NULL {capability}"
        ))
        .bind(project)
        .bind(input.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(Error::missing)?;
    if revision != input.revision {
        return Err(Error::conflict("secret_rotation_changed"));
    }
    let target = format!("{kind}/{}", input.id);
    if matches!(input.operation, Operation::RevokePrevious) {
        if has_previous {
            sqlx::query(&format!(
                "UPDATE {table} SET previous_secret_digest=NULL,previous_secret_expires_at=NULL
                 WHERE project_id=$1 AND id=$2"
            ))
            .bind(project)
            .bind(input.id)
            .execute(&mut *tx)
            .await?;
            audit(
                &mut tx,
                Some(project),
                actor.audit(project),
                "secret.previous_revoked",
                &target,
            )
            .await?;
        }
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT.into_response());
    }

    let replace = matches!(input.operation, Operation::ReplaceNew);
    if replace != overlapping {
        return Err(Error::conflict("secret_rotation_changed"));
    }
    let secret = token();
    let sqlx::types::Json(deadline): sqlx::types::Json<String> = sqlx::query_scalar(&format!(
        "UPDATE {table} SET previous_secret_digest=CASE WHEN $5 THEN previous_secret_digest ELSE secret_digest END,
         previous_secret_expires_at=CASE WHEN $5 THEN previous_secret_expires_at ELSE clock_timestamp()+interval '24 hours' END,
         secret_digest=$3,secret_revision=$4
         WHERE project_id=$1 AND id=$2 AND (NOT $5 OR previous_secret_expires_at>clock_timestamp())
         RETURNING to_jsonb(previous_secret_expires_at)"
    ))
    .bind(project)
    .bind(input.id)
    .bind(digest(&secret))
    .bind(Uuid::new_v4())
    .bind(replace)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| Error::conflict("secret_rotation_changed"))?;
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        if replace {
            "secret.new_replaced"
        } else {
            "secret.rotated"
        },
        &target,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":input.id,"secret":secret,"kind":kind,"previous_secret_expires_at":deadline,
            "token_endpoint_auth_method":method}),
    )
    .into_response())
}
