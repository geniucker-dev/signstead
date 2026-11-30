use crate::*;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

pub(crate) struct Keyring(BTreeMap<i32, Zeroizing<[u8; 32]>>);

impl Keyring {
    pub(crate) fn load() -> std::result::Result<Self, &'static str> {
        let mut ring = Self(BTreeMap::new());
        if let Some(file) = std::env::var_os("SIGNSTEAD_KEK_FILE") {
            ring.insert(1, Path::new(&file))?;
        }
        if let Some(dir) = std::env::var_os("SIGNSTEAD_KEK_DIR") {
            for entry in std::fs::read_dir(dir).map_err(|_| "Could not read KEK directory")? {
                let path = entry
                    .map_err(|_| "Could not read KEK directory entry")?
                    .path();
                if path.extension().is_none_or(|extension| extension != "key") {
                    continue;
                }
                let version = path
                    .file_stem()
                    .and_then(|stem| stem.to_str())
                    .and_then(|stem| {
                        stem.parse::<i32>()
                            .ok()
                            .filter(|v| *v > 0 && v.to_string() == stem)
                    })
                    .ok_or("KEK files must be named VERSION.key with a positive version number")?;
                ring.insert(version, &path)?;
            }
        }
        if ring.0.is_empty() {
            return Err("Set SIGNSTEAD_KEK_FILE or SIGNSTEAD_KEK_DIR");
        }
        Ok(ring)
    }

    fn insert(&mut self, version: i32, path: &Path) -> std::result::Result<(), &'static str> {
        let raw = Zeroizing::new(std::fs::read(path).map_err(|_| "Could not read a KEK file")?);
        let bytes: [u8; 32] = raw
            .as_slice()
            .try_into()
            .map_err(|_| "KEK files must contain exactly 32 raw bytes")?;
        let bytes = Zeroizing::new(bytes);
        if let Some(existing) = self.0.get(&version)
            && !security::equal(&existing[..], &bytes[..])
        {
            return Err("Conflicting KEK files for one version");
        }
        self.0.insert(version, bytes);
        Ok(())
    }

    pub(crate) fn key(&self, version: i32) -> Result<&[u8; 32]> {
        self.0
            .get(&version)
            .map(|key| &**key)
            .ok_or_else(|| Error::conflict("kek_version_unavailable"))
    }

    pub(crate) fn decoy_key(&self, version: i32) -> Result<Zeroizing<[u8; 32]>> {
        let mut digest = Sha256::new();
        digest.update(b"signstead passkey padding key\0");
        digest.update(self.key(version)?);
        Ok(Zeroizing::new(digest.finalize().into()))
    }
}

fn fingerprint(key: &[u8; 32]) -> Vec<u8> {
    let mut digest = Sha256::new();
    digest.update(b"signstead KEK fingerprint\0");
    digest.update(key);
    digest.finalize().to_vec()
}

// Sealing operations must lock this row before taking any project row lock.
pub(crate) async fn lock_policy(tx: &mut Tx<'_>, exclusive: bool) -> Result<i32> {
    let lock = if exclusive { "FOR UPDATE" } else { "FOR SHARE" };
    Ok(sqlx::query_scalar(&format!(
        "SELECT version FROM kek_policy WHERE singleton {lock}"
    ))
    .fetch_one(&mut **tx)
    .await?)
}

pub(crate) async fn write_version(tx: &mut Tx<'_>, keys: &Keyring) -> Result<i32> {
    let version = lock_policy(tx, false).await?;
    match registered(tx, version).await? {
        Some(Some(saved)) if security::equal(&saved, &fingerprint(keys.key(version)?)) => {
            Ok(version)
        }
        _ => Err(Error::conflict("kek_version_key_mismatch")),
    }
}

async fn registered(tx: &mut Tx<'_>, version: i32) -> Result<Option<Option<Vec<u8>>>> {
    Ok(
        sqlx::query_scalar("SELECT fingerprint FROM kek_versions WHERE version=$1")
            .bind(version)
            .fetch_optional(&mut **tx)
            .await?,
    )
}

async fn remember(tx: &mut Tx<'_>, keys: &Keyring, version: i32) -> Result<()> {
    let check = fingerprint(keys.key(version)?);
    match registered(tx, version).await? {
        Some(Some(previous)) if security::equal(&previous, &check) => Ok(()),
        Some(Some(_)) => Err(Error::conflict("kek_version_key_mismatch")),
        _ => {
            sqlx::query(
                "INSERT INTO kek_versions (version,fingerprint) VALUES ($1,$2)
                ON CONFLICT (version) DO UPDATE SET fingerprint=excluded.fingerprint",
            )
            .bind(version)
            .bind(check)
            .execute(&mut **tx)
            .await?;
            Ok(())
        }
    }
}

pub(crate) async fn initialize(db: &PgPool, keys: &Keyring) -> Result<i32> {
    let mut tx = db.begin().await?;
    let version = lock_policy(&mut tx, true).await?;
    remember(&mut tx, keys, version).await?;
    envelopes(&mut tx, keys, version, None).await?;
    tx.commit().await?;
    Ok(version)
}

pub(crate) async fn status(db: &PgPool) -> Result<Value> {
    let mut tx = db.begin().await?;
    let version = lock_policy(&mut tx, false).await?;
    let history: Vec<i32> = sqlx::query_scalar(
        "SELECT version FROM kek_versions WHERE fingerprint IS NOT NULL ORDER BY version",
    )
    .fetch_all(&mut *tx)
    .await?;
    let keys: i64 =
        sqlx::query_scalar("SELECT count(*) FROM signing_keys WHERE encrypted_key IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
    let domains: i64 =
        sqlx::query_scalar("SELECT count(*) FROM projects WHERE domain_txt_envelope IS NOT NULL")
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(
        json!({"version":version,"registered_versions":history,"signing_envelopes":keys,"domain_txt_envelopes":domains}),
    )
}

pub(crate) async fn rewrap(db: &PgPool, keys: &Keyring, from: i32, to: i32) -> Result<Value> {
    let mut tx = db.begin().await?;
    let current = lock_policy(&mut tx, true).await?;
    if current != from && current != to {
        return Err(Error::conflict("kek_source_version_changed"));
    }
    remember(&mut tx, keys, current).await?;
    let target = if current == to {
        None
    } else {
        remember(&mut tx, keys, to).await?;
        Some(to)
    };
    let (signing, domains) = envelopes(&mut tx, keys, current, target).await?;
    if let Some(version) = target {
        sqlx::query("UPDATE kek_policy SET version=$1 WHERE singleton")
            .bind(version)
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            None,
            None,
            "kek.rewrapped",
            &format!("{from}->{to}; signing={signing}; domain_txt={domains}"),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(
        json!({"version":to,"signing_envelopes":signing,"domain_txt_envelopes":domains,"changed":target.is_some()}),
    )
}

// The policy lock prevents new sealed rows until this transaction commits.
async fn envelopes(
    tx: &mut Tx<'_>,
    keys: &Keyring,
    current: i32,
    target: Option<i32>,
) -> Result<(usize, usize)> {
    let from = keys.key(current)?;
    let to = target
        .map(|version| keys.key(version).map(|key| (version, key)))
        .transpose()?;
    let domains: Vec<(Uuid, String, i32, Vec<u8>)> = sqlx::query_as(
        "SELECT id,host,domain_txt_kek_version,domain_txt_envelope FROM projects
          WHERE domain_txt_envelope IS NOT NULL ORDER BY id FOR UPDATE",
    )
    .fetch_all(&mut **tx)
    .await?;
    let signing: Vec<(Uuid, Uuid, i32, Vec<u8>)> = sqlx::query_as(
        "SELECT project_id,kid,kek_version,encrypted_key FROM signing_keys
          WHERE encrypted_key IS NOT NULL ORDER BY project_id,kid FOR UPDATE",
    )
    .fetch_all(&mut **tx)
    .await?;
    for (project, kid, version, copy) in &signing {
        if *version != current {
            return Err(Error::conflict("kek_envelope_version_mismatch"));
        }
        let clear = Zeroizing::new(
            security::open(
                from,
                security::key_aad(current, *project, *kid).as_bytes(),
                copy,
            )
            .map_err(|_| Error::conflict("kek_envelope_authentication_failed"))?,
        );
        if let Some((version, key)) = to {
            let wrapped = security::seal(
                key,
                security::key_aad(version, *project, *kid).as_bytes(),
                &clear,
            )?;
            sqlx::query("UPDATE signing_keys SET kek_version=$3,encrypted_key=$4 WHERE project_id=$1 AND kid=$2")
                .bind(project).bind(kid).bind(version).bind(wrapped).execute(&mut **tx).await?;
        }
    }
    for (project, host, version, copy) in &domains {
        if *version != current {
            return Err(Error::conflict("kek_envelope_version_mismatch"));
        }
        let clear = Zeroizing::new(
            security::open(
                from,
                security::domain_aad(current, *project, host).as_bytes(),
                copy,
            )
            .map_err(|_| Error::conflict("kek_envelope_authentication_failed"))?,
        );
        if let Some((version, key)) = to {
            let wrapped = security::seal(
                key,
                security::domain_aad(version, *project, host).as_bytes(),
                &clear,
            )?;
            sqlx::query(
                "UPDATE projects SET domain_txt_kek_version=$2,domain_txt_envelope=$3 WHERE id=$1",
            )
            .bind(project)
            .bind(version)
            .bind(wrapped)
            .execute(&mut **tx)
            .await?;
        }
    }
    Ok((signing.len(), domains.len()))
}
