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

pub(crate) enum KeyCommand {
    CheckFiles(Vec<i32>),
    Status(Uuid),
    Rotate(Uuid, String, Uuid),
    KekStatus,
    Rewrap(i32, i32, i64),
}

impl KeyCommand {
    pub(crate) fn parse(args: &[&str]) -> std::result::Result<Self, &'static str> {
        let usage = "Usage: signstead key check-files VERSION [VERSION ...] | key status PROJECT | key rotate PROJECT publish|activate|retire KID | key kek-status | key rewrap FROM TO EXPECTED_REVISION";
        let version = |value: &str| value.parse::<i32>().ok().filter(|v| *v > 0).ok_or(usage);
        let id = |value: &str| value.parse::<Uuid>().map_err(|_| usage);
        match args {
            ["check-files", versions @ ..] if !versions.is_empty() => Ok(Self::CheckFiles(
                versions
                    .iter()
                    .map(|v| version(v))
                    .collect::<std::result::Result<_, _>>()?,
            )),
            ["status", project] => Ok(Self::Status(id(project)?)),
            ["rotate", project, operation, key]
                if matches!(*operation, "publish" | "activate" | "retire") =>
            {
                Ok(Self::Rotate(id(project)?, (*operation).into(), id(key)?))
            }
            ["kek-status"] => Ok(Self::KekStatus),
            ["rewrap", from, to, revision] => {
                let from = version(from)?;
                let to = version(to)?;
                let revision = revision
                    .parse::<i64>()
                    .ok()
                    .filter(|v| *v >= 0)
                    .ok_or(usage)?;
                if from == to {
                    return Err(usage);
                }
                Ok(Self::Rewrap(from, to, revision))
            }
            _ => Err(usage),
        }
    }

    pub(crate) async fn run(
        self,
        db: &PgPool,
    ) -> std::result::Result<Value, Box<dyn std::error::Error>> {
        let result = match self {
            Self::CheckFiles(_) => return Err("Key file checks do not use the database".into()),
            Self::Status(project) => {
                let mut tx = db.begin().await.map_err(|_| "Database unavailable")?;
                status(&mut tx, project).await
            }
            Self::Rotate(project, operation, kid) => {
                let ring = (operation != "retire")
                    .then(kek::Keyring::load)
                    .transpose()?;
                rotate(db, project, &operation, kid, ring.as_ref()).await
            }
            Self::KekStatus => kek::status(db).await,
            Self::Rewrap(from, to, revision) => {
                kek::rewrap(db, &kek::Keyring::load()?, from, to, revision).await
            }
        };
        result.map_err(|error| error.1.into())
    }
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
        audit(
            &mut tx,
            Some(project),
            AuditActor::System,
            action,
            &kid.to_string(),
        )
        .await?;
    }
    let result = status(&mut tx, project).await?;
    tx.commit().await?;
    Ok(result)
}
