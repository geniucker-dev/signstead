use crate::*;

pub(crate) const JWKS_MAX_AGE: i64 = 60;
pub(crate) const TOKEN_LIFETIME: i64 = 300;
const CLOCK_SKEW: i64 = 60;

#[derive(sqlx::FromRow)]
struct Key {
    state: String,
    encrypted_key: Option<Vec<u8>>,
    kek_version: i32,
    ready: bool,
    retire_after: Option<i64>,
}

async fn get(tx: &mut Tx<'_>, project: Uuid, kid: Uuid) -> Result<Option<Key>> {
    Ok(sqlx::query_as(
        "SELECT state,encrypted_key,kek_version,retire_after,
            published_at+$3*interval '1 second'<=clock_timestamp() AS ready
         FROM signing_keys WHERE project_id=$1 AND kid=$2",
    )
    .bind(project)
    .bind(kid)
    .bind(JWKS_MAX_AGE)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn active_key(tx: &mut Tx<'_>, project: Uuid) -> Result<(Uuid, i32, Vec<u8>)> {
    Ok(sqlx::query_as(
        "SELECT kid,kek_version,encrypted_key FROM signing_keys WHERE project_id=$1 AND state='active'",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await?)
}

async fn status(tx: &mut Tx<'_>, project: Uuid) -> Result<Value> {
    let (state, issuer): (String, Option<String>) =
        sqlx::query_as("SELECT state,issuer FROM projects WHERE id=$1")
            .bind(project)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(Error::missing)?;
    let keys: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('kid',kid,'state',state,'published_at',published_at,
         'activate_after',CASE WHEN state='next' THEN published_at+$2*interval '1 second' END,
         'retire_after_unix',retire_after,'kek_version',kek_version)
         FROM signing_keys WHERE project_id=$1 ORDER BY published_at,kid",
    )
    .bind(project)
    .bind(JWKS_MAX_AGE)
    .fetch_all(&mut **tx)
    .await?;
    Ok(json!({"project":project,"project_state":state,"issuer":issuer,"keys":keys}))
}

pub(crate) async fn cli(
    db: &PgPool,
    args: Vec<String>,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let usage = "Usage: signstead key status PROJECT | key rotate PROJECT publish|activate|retire KID | key kek-status | key rewrap FROM TO EXPECTED_REVISION";
    let result = match args.as_slice() {
        [command, project] if command == "status" => {
            let project = project.parse::<Uuid>().map_err(|_| usage)?;
            let mut tx = db.begin().await.map_err(|_| "Database unavailable")?;
            status(&mut tx, project).await
        }
        [command, project, operation, key] if command == "rotate" => {
            let project = project.parse::<Uuid>().map_err(|_| usage)?;
            let kid = key.parse::<Uuid>().map_err(|_| usage)?;
            let ring = match operation.as_str() {
                "publish" | "activate" => Some(kek::Keyring::load()?),
                "retire" => None,
                _ => return Err(usage.into()),
            };
            rotate(db, project, operation, kid, ring.as_ref()).await
        }
        [command] if command == "kek-status" => kek::status(db).await,
        [command, from, to, revision] if command == "rewrap" => {
            let from = from
                .parse::<i32>()
                .ok()
                .filter(|version| *version > 0)
                .ok_or(usage)?;
            let to = to
                .parse::<i32>()
                .ok()
                .filter(|version| *version > 0 && *version != from)
                .ok_or(usage)?;
            let revision = revision
                .parse::<i64>()
                .ok()
                .filter(|revision| *revision >= 0)
                .ok_or(usage)?;
            kek::rewrap(db, &kek::Keyring::load()?, from, to, revision).await
        }
        _ => return Err(usage.into()),
    };
    result.map_err(|error| error.1.into())
}

async fn rotate(
    db: &PgPool,
    project: Uuid,
    operation: &str,
    kid: Uuid,
    keys: Option<&kek::Keyring>,
) -> Result<Value> {
    let mut tx = db.begin().await?;
    let version = match keys {
        Some(keys) => kek::write_version(&mut tx, keys).await?,
        None => kek::lock_policy(&mut tx, false).await?,
    };
    let project_state: String =
        sqlx::query_scalar("SELECT state FROM projects WHERE id=$1 FOR UPDATE")
            .bind(project)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)?;
    let key = get(&mut tx, project, kid).await?;
    let action = match (operation, key) {
        ("publish", Some(_)) => None,
        ("publish", None) => {
            if project_state != "active" {
                return Err(Error::conflict("project_not_active"));
            }
            let next: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM signing_keys WHERE project_id=$1 AND state='next')",
            )
            .bind(project)
            .fetch_one(&mut *tx)
            .await?;
            if next {
                return Err(Error::conflict("signing_key_already_pending"));
            }
            let keys = keys.ok_or_else(Error::internal)?;
            let (current, old_version, envelope) = active_key(&mut tx, project).await?;
            security::decrypt(
                keys.key(old_version)?,
                old_version,
                project,
                current,
                &envelope,
            )?;
            let (envelope, jwk) =
                security::signing_key(keys.key(version)?, version, project, kid).await?;
            sqlx::query(
                "INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk,state)
                VALUES ($1,$2,$3,$4,$5,'next')",
            )
            .bind(project)
            .bind(kid)
            .bind(version)
            .bind(envelope)
            .bind(jwk)
            .execute(&mut *tx)
            .await?;
            Some("signing_key.published")
        }
        ("activate", Some(Key { state, .. })) if state != "next" => None,
        ("activate", Some(next)) => {
            if project_state != "active" {
                return Err(Error::conflict("project_not_active"));
            }
            if !next.ready {
                return Err(Error::conflict("signing_key_cache_window"));
            }
            let keys = keys.ok_or_else(Error::internal)?;
            security::decrypt(
                keys.key(next.kek_version)?,
                next.kek_version,
                project,
                kid,
                &next.encrypted_key.ok_or_else(Error::internal)?,
            )?;
            sqlx::query("UPDATE signing_keys SET state='retiring',encrypted_key=NULL,
                retire_after=GREATEST(last_token_expires,floor(extract(epoch FROM clock_timestamp()))::bigint+$2)+$3
                WHERE project_id=$1 AND state='active'")
                .bind(project).bind(TOKEN_LIFETIME).bind(CLOCK_SKEW).execute(&mut *tx).await?;
            sqlx::query("UPDATE signing_keys SET state='active' WHERE project_id=$1 AND kid=$2")
                .bind(project)
                .bind(kid)
                .execute(&mut *tx)
                .await?;
            Some("signing_key.activated")
        }
        ("retire", Some(Key { state, .. })) if state == "retired" => None,
        (
            "retire",
            Some(Key {
                state,
                retire_after: Some(deadline),
                ..
            }),
        ) if state == "retiring" => {
            let retired = sqlx::query(
                "UPDATE signing_keys SET state='retired' WHERE project_id=$1 AND kid=$2
                AND extract(epoch FROM clock_timestamp()) >= $3::bigint",
            )
            .bind(project)
            .bind(kid)
            .bind(deadline)
            .execute(&mut *tx)
            .await?
            .rows_affected();
            if retired != 1 {
                return Err(Error::conflict("signing_key_retention_window"));
            }
            Some("signing_key.retired")
        }
        (_, None) => return Err(Error::missing()),
        _ => return Err(Error::conflict("invalid_signing_key_state")),
    };
    if let Some(action) = action {
        audit(&mut tx, Some(project), None, action, &kid.to_string()).await?;
    }
    let result = status(&mut tx, project).await?;
    tx.commit().await?;
    Ok(result)
}
