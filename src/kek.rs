use crate::*;
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, path::Path};
use zeroize::Zeroizing;

pub(crate) struct Keyring(BTreeMap<i32, Zeroizing<[u8; 32]>>);

pub(crate) fn check_files(versions: &[i32]) -> std::result::Result<(), String> {
    let ring = Keyring::load_files(true)?;
    for version in versions {
        if !ring.0.contains_key(version) {
            return Err(format!(
                "KEK version {version} is missing from the configured keyring"
            ));
        }
    }
    Ok(())
}

impl Keyring {
    #[cfg(test)]
    pub(crate) fn test_only(key: [u8; 32]) -> Self {
        Self(BTreeMap::from([(1, Zeroizing::new(key))]))
    }

    pub(crate) fn load() -> std::result::Result<Self, String> {
        Self::load_files(false)
    }

    fn load_files(preflight: bool) -> std::result::Result<Self, String> {
        let mut ring = Self(BTreeMap::new());
        if let Some(file) = std::env::var_os("SIGNSTEAD_KEK_FILE") {
            ring.insert(1, Path::new(&file))?;
        }
        if let Some(dir) = std::env::var_os("SIGNSTEAD_KEK_DIR") {
            let dir = Path::new(&dir);
            for entry in std::fs::read_dir(dir)
                .map_err(|_| format!("Could not enumerate KEK directory {}", dir.display()))?
            {
                let path = entry
                    .map_err(|_| {
                        format!("Could not read an entry in KEK directory {}", dir.display())
                    })?
                    .path();
                if preflight
                    && matches!(
                        path.file_name().and_then(|name| name.to_str()),
                        Some("1.key.new" | "2.key.new")
                    )
                {
                    return Err(format!(
                        "Pending KEK file {}. Have a host operator with access inspect it before retrying. No files changed.",
                        path.display()
                    ));
                }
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
                    .ok_or_else(|| {
                        format!(
                            "Invalid KEK filename {}; expected VERSION.key",
                            path.display()
                        )
                    })?;
                ring.insert(version, &path)?;
            }
        }
        if ring.0.is_empty() {
            return Err("No KEK files found. Set SIGNSTEAD_KEK_FILE or SIGNSTEAD_KEK_DIR".into());
        }
        Ok(ring)
    }

    fn insert(&mut self, version: i32, path: &Path) -> std::result::Result<(), String> {
        let raw = Zeroizing::new(
            std::fs::read(path)
                .map_err(|_| format!("Could not read KEK file {}", path.display()))?,
        );
        let bytes: [u8; 32] = raw.as_slice().try_into().map_err(|_| {
            format!(
                "KEK file {} must contain exactly 32 raw bytes",
                path.display()
            )
        })?;
        let bytes = Zeroizing::new(bytes);
        if let Some(existing) = self.0.get(&version)
            && !security::equal(&existing[..], &bytes[..])
        {
            return Err(format!(
                "Conflicting KEK file {} for version {version}",
                path.display()
            ));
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

    fn legacy_decoy_key(&self, version: i32) -> Result<Zeroizing<[u8; 32]>> {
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

fn decoy_aad(version: i32) -> String {
    format!("signstead:passkey-padding:kek:{version}")
}

// Callers hold the policy lock exclusively. The envelope's version is the
// policy version, so initialization and rotation cannot observe different keys.
async fn passkey_decoy(
    tx: &mut Tx<'_>,
    keys: &Keyring,
    version: i32,
) -> Result<Zeroizing<[u8; 32]>> {
    let envelope: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT passkey_decoy_envelope FROM kek_policy WHERE singleton")
            .fetch_one(&mut **tx)
            .await?;
    let adopt_legacy = matches!(registered(tx, version).await?, Some(Some(_)));
    remember(tx, keys, version).await?;
    let kek = keys.key(version)?;
    let aad = decoy_aad(version);
    if let Some(envelope) = envelope {
        let clear = Zeroizing::new(
            security::open(kek, aad.as_bytes(), &envelope)
                .map_err(|_| Error::conflict("kek_envelope_authentication_failed"))?,
        );
        let mut decoy = Zeroizing::new([0; 32]);
        if clear.len() != decoy.len() {
            return Err(Error::conflict("kek_envelope_authentication_failed"));
        }
        decoy.copy_from_slice(&clear);
        return Ok(decoy);
    }

    // A registered 0014 installation already served values derived this way.
    // New and pre-0014 installations start with independent random material.
    let decoy = if adopt_legacy {
        keys.legacy_decoy_key(version)?
    } else {
        Zeroizing::new(security::random())
    };
    let wrapped = security::seal(kek, aad.as_bytes(), &decoy[..])?;
    sqlx::query("UPDATE kek_policy SET passkey_decoy_envelope=$1 WHERE singleton")
        .bind(wrapped)
        .execute(&mut **tx)
        .await?;
    Ok(decoy)
}

pub(crate) async fn initialize(db: &PgPool, keys: &Keyring) -> Result<Zeroizing<[u8; 32]>> {
    let mut tx = db.begin().await?;
    let version = lock_policy(&mut tx, true).await?;
    let decoy = passkey_decoy(&mut tx, keys, version).await?;
    envelopes(&mut tx, keys, version, None).await?;
    tx.commit().await?;
    Ok(decoy)
}

pub(crate) async fn status(db: &PgPool) -> Result<Value> {
    let mut tx = db.begin().await?;
    let version = lock_policy(&mut tx, false).await?;
    let revision: i64 = sqlx::query_scalar("SELECT revision FROM kek_policy WHERE singleton")
        .fetch_one(&mut *tx)
        .await?;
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
        json!({"version":version,"revision":revision,"registered_versions":history,"signing_envelopes":keys,"domain_txt_envelopes":domains}),
    )
}

pub(crate) async fn rewrap(
    db: &PgPool,
    keys: &Keyring,
    from: i32,
    to: i32,
    expected_revision: i64,
) -> Result<Value> {
    let mut tx = db.begin().await?;
    let (current, revision, previous): (i32, i64, Option<i32>) = sqlx::query_as(
        "SELECT version,revision,previous_version FROM kek_policy WHERE singleton FOR UPDATE",
    )
    .fetch_one(&mut *tx)
    .await?;
    let next_revision = expected_revision
        .checked_add(1)
        .ok_or_else(|| Error::conflict("kek_revision_changed"))?;
    let retry = revision == next_revision && current == to && previous == Some(from);
    if !retry && (revision != expected_revision || current != from) {
        return Err(Error::conflict("kek_revision_changed"));
    }

    let decoy = passkey_decoy(&mut tx, keys, current).await?;
    let target = if retry {
        None
    } else {
        remember(&mut tx, keys, to).await?;
        Some(to)
    };
    let (signing, domains) = envelopes(&mut tx, keys, current, target).await?;
    if let Some(version) = target {
        let wrapped = security::seal(
            keys.key(version)?,
            decoy_aad(version).as_bytes(),
            &decoy[..],
        )?;
        sqlx::query(
            "UPDATE kek_policy SET version=$1,revision=$2,previous_version=$3,passkey_decoy_envelope=$4
             WHERE singleton",
        )
        .bind(version)
        .bind(next_revision)
        .bind(from)
        .bind(wrapped)
        .execute(&mut *tx)
        .await?;
        audit(
            &mut tx,
            None,
            AuditActor::System,
            "kek.rewrapped",
            &format!(
                "{from}->{to}; revision={next_revision}; signing={signing}; domain_txt={domains}"
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(
        json!({"version":to,"revision":next_revision,"signing_envelopes":signing,"domain_txt_envelopes":domains,"changed":!retry}),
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
