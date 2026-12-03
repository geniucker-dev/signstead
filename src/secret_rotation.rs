use crate::*;
use axum::Extension;
use security::{SealedSecret, SecretContext, SecretPurpose, digest, equal};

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

impl Kind {
    fn target(&self) -> (&'static str, &'static str, &'static str, SecretPurpose) {
        match self {
            Self::Website => (
                "oauth_clients",
                "website",
                "AND oidc_enabled AND NOT dynamic",
                SecretPurpose::OAuthClient,
            ),
            Self::McpClient => (
                "oauth_clients",
                "mcp-client",
                "AND NOT oidc_enabled AND NOT dynamic",
                SecretPurpose::OAuthClient,
            ),
            Self::McpResource => (
                "api_resources",
                "mcp-resource",
                "AND access_token_format = 'opaque'",
                SecretPurpose::ApiResource,
            ),
        }
    }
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
    let (mut tx, actor, version) = if matches!(input.operation, Operation::RevokePrevious) {
        let (tx, actor) = project_admin::write(&app, &headers, &row).await?;
        (tx, actor, None)
    } else {
        let (tx, actor, version) = project_admin::write_with_kek(&app, &headers, &row).await?;
        actor.require_delivery(&headers)?;
        (tx, actor, Some(version))
    };
    let project = row.id;
    let (table, kind, capability, purpose) = input.kind.target();
    let (revision, has_previous, overlapping): (Uuid, bool, bool) = sqlx::query_as(&format!(
        "SELECT secret_revision,previous_secret_digest IS NOT NULL,
         COALESCE(previous_secret_expires_at > clock_timestamp(),false)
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
    let Some(version) = version else {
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
    };

    let replace = matches!(input.operation, Operation::ReplaceNew);
    if replace != overlapping {
        return Err(Error::conflict("secret_rotation_changed"));
    }
    let secret = SealedSecret::generate(
        app.0.keys.key(version)?,
        version,
        purpose,
        project,
        input.id,
    )?;
    let sqlx::types::Json(deadline): sqlx::types::Json<String> = sqlx::query_scalar(&format!(
        "UPDATE {table} SET previous_secret_digest=CASE WHEN $5 THEN previous_secret_digest ELSE secret_digest END,
         previous_secret_expires_at=CASE WHEN $5 THEN previous_secret_expires_at ELSE clock_timestamp()+interval '24 hours' END,
         secret_digest=$3,secret_revision=$4,secret_kek_version=$6,secret_envelope=$7
         WHERE project_id=$1 AND id=$2 AND (NOT $5 OR previous_secret_expires_at>clock_timestamp())
         RETURNING to_jsonb(previous_secret_expires_at)"
    ))
    .bind(project)
    .bind(input.id)
    .bind(secret.digest)
    .bind(secret.revision)
    .bind(replace)
    .bind(version)
    .bind(secret.envelope)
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
        json!({"id":input.id,"secret_revision":secret.revision,"secret_retrievable":true,
            "previous_secret_expires_at":deadline}),
    )
    .into_response())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reveal {
    id: Uuid,
    kind: Kind,
    revision: Uuid,
}

#[derive(Serialize)]
struct Revealed<'a> {
    secret: &'a str,
}

pub(crate) async fn reveal(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Reveal>,
) -> Result<Response> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    actor.require_delivery(&headers)?;
    let (table, _, capability, purpose) = input.kind.target();
    let (revision, version, envelope): (Uuid, Option<i32>, Option<Vec<u8>>) =
        sqlx::query_as(&format!(
            "SELECT secret_revision,secret_kek_version,secret_envelope FROM {table}
             WHERE project_id=$1 AND id=$2 AND secret_digest IS NOT NULL {capability} FOR UPDATE"
        ))
        .bind(row.id)
        .bind(input.id)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(Error::missing)?;
    if revision != input.revision {
        return Err(Error::conflict("secret_rotation_changed"));
    }
    let (version, envelope) = match (version, envelope) {
        (Some(version), Some(envelope)) => (version, envelope),
        (None, None) => return Err(Error::conflict("secret_not_retrievable")),
        _ => return Err(Error::internal()),
    };
    let ctx = SecretContext {
        purpose,
        project: row.id,
        id: input.id,
        revision,
    };
    let clear = security::open_secret(app.0.keys.key(version)?, version, ctx, &envelope)?;
    let secret = std::str::from_utf8(&clear).map_err(|_| Error::internal())?;
    let action = match purpose {
        SecretPurpose::OAuthClient => "application.secret_revealed",
        SecretPurpose::ApiResource => "resource.secret_revealed",
    };
    audit(
        &mut tx,
        Some(row.id),
        actor.audit(row.id),
        action,
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok((oidc::CREDENTIAL_RESPONSE_HEADERS, Json(Revealed { secret })).into_response())
}
