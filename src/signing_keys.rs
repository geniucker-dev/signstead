use crate::*;

pub(crate) const JWKS_MAX_AGE: i64 = 60;
pub(crate) const TOKEN_LIFETIME: i64 = 300;
const CLOCK_SKEW: i64 = 60;

#[derive(sqlx::FromRow)]
struct Key {
    state: String,
    encrypted_key: Option<Vec<u8>>,
    ready: bool,
    retire_after: Option<i64>,
}

async fn get(tx: &mut Tx<'_>, project: Uuid, kid: Uuid) -> Result<Option<Key>> {
    Ok(sqlx::query_as(
        "SELECT state,encrypted_key,retire_after,
            published_at+$3*interval '1 second'<=clock_timestamp() AS ready
         FROM signing_keys WHERE project_id=$1 AND kid=$2",
    )
    .bind(project)
    .bind(kid)
    .bind(JWKS_MAX_AGE)
    .fetch_optional(&mut **tx)
    .await?)
}

async fn active_key(tx: &mut Tx<'_>, project: Uuid) -> Result<(Uuid, Vec<u8>)> {
    Ok(sqlx::query_as(
        "SELECT kid,encrypted_key FROM signing_keys WHERE project_id=$1 AND state='active'",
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

pub(crate) fn load_legacy_kek() -> std::result::Result<[u8; 32], &'static str> {
    let path = std::env::var_os("SIGNSTEAD_KEK_FILE").ok_or("SIGNSTEAD_KEK_FILE is required")?;
    std::fs::read(path)
        .map_err(|_| "Could not read KEK file")?
        .try_into()
        .map_err(|_| "KEK file must contain exactly 32 raw bytes")
}

pub(crate) async fn cli(
    db: &PgPool,
    args: Vec<String>,
) -> std::result::Result<Value, Box<dyn std::error::Error>> {
    let usage = "Usage: signstead key status PROJECT | signstead key rotate PROJECT publish|activate|retire KID";
    let project = args
        .get(1)
        .and_then(|id| id.parse::<Uuid>().ok())
        .ok_or(usage)?;
    let result = match args.as_slice() {
        [command, _] if command == "status" => {
            let mut tx = db.begin().await.map_err(|_| "Database unavailable")?;
            status(&mut tx, project).await
        }
        [command, _, operation, key] if command == "rotate" => {
            let kid = key.parse::<Uuid>().map_err(|_| usage)?;
            let kek = match operation.as_str() {
                "publish" | "activate" => Some(load_legacy_kek()?),
                "retire" => None,
                _ => return Err(usage.into()),
            };
            rotate(db, project, operation, kid, kek).await
        }
        _ => return Err(usage.into()),
    };
    result.map_err(|e| e.1.into())
}

async fn rotate(
    db: &PgPool,
    project: Uuid,
    operation: &str,
    kid: Uuid,
    kek: Option<[u8; 32]>,
) -> Result<Value> {
    let mut tx = db.begin().await?;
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
            let kek = kek.ok_or_else(Error::internal)?;
            let (current, envelope) = active_key(&mut tx, project).await?;
            security::decrypt(&kek, project, current, &envelope)?;
            let (envelope, jwk) = security::signing_key(kek, project, kid).await?;
            sqlx::query(
                "INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk,state)
                VALUES ($1,$2,1,$3,$4,'next')",
            )
            .bind(project)
            .bind(kid)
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
            let kek = kek.ok_or_else(Error::internal)?;
            security::decrypt(
                &kek,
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
