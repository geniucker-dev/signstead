use crate::*;
use security::{SecretContext, SecretPurpose};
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
        Self::test_versions([(1, key)])
    }

    #[cfg(test)]
    pub(crate) fn test_versions(versions: impl IntoIterator<Item = (i32, [u8; 32])>) -> Self {
        Self(
            versions
                .into_iter()
                .map(|(version, key)| (version, Zeroizing::new(key)))
                .collect(),
        )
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
        return open_decoy(kek, version, &envelope);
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

fn open_decoy(kek: &[u8; 32], version: i32, envelope: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let clear = Zeroizing::new(
        security::open(kek, decoy_aad(version).as_bytes(), envelope)
            .map_err(|_| Error::conflict("kek_envelope_authentication_failed"))?,
    );
    let mut decoy = Zeroizing::new([0; 32]);
    if clear.len() != decoy.len() {
        return Err(Error::conflict("kek_envelope_authentication_failed"));
    }
    decoy.copy_from_slice(&clear);
    Ok(decoy)
}

pub(crate) async fn initialize(db: &PgPool, keys: &Keyring) -> Result<Zeroizing<[u8; 32]>> {
    let mut tx = db.begin().await?;
    sqlx::query("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
        .execute(&mut *tx)
        .await?;
    let (version, saved, envelope): (i32, Option<Vec<u8>>, Option<Vec<u8>>) = sqlx::query_as(
        "SELECT p.version,v.fingerprint,p.passkey_decoy_envelope
         FROM kek_policy p LEFT JOIN kek_versions v ON v.version=p.version WHERE p.singleton",
    )
    .fetch_one(&mut *tx)
    .await?;
    if let Some(saved) = saved {
        let key = keys.key(version)?;
        if !security::equal(&saved, &fingerprint(key)) {
            return Err(Error::conflict("kek_version_key_mismatch"));
        }
        if let Some(envelope) = envelope {
            let decoy = open_decoy(key, version, &envelope)?;
            let envelopes = read_envelopes(&mut tx, EnvelopeRead::Snapshot).await?;
            process_envelopes(&mut tx, keys, version, None, envelopes).await?;
            tx.commit().await?;
            return Ok(decoy);
        }
    }
    tx.commit().await?;
    let mut tx = db.begin().await?;
    let version = lock_policy(&mut tx, true).await?;
    let envelopes = read_envelopes(&mut tx, EnvelopeRead::ForUpdate).await?;
    let decoy = passkey_decoy(&mut tx, keys, version).await?;
    process_envelopes(&mut tx, keys, version, None, envelopes).await?;
    tx.commit().await?;
    Ok(decoy)
}

pub(crate) async fn status(db: &PgPool) -> Result<Value> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object(
            'version',p.version,
            'revision',p.revision,
            'registered_versions',ARRAY(SELECT version FROM kek_versions WHERE fingerprint IS NOT NULL ORDER BY version),
            'signing_envelopes',(SELECT count(*) FROM signing_keys WHERE encrypted_key IS NOT NULL),
            'domain_txt_envelopes',(SELECT count(*) FROM projects WHERE domain_txt_envelope IS NOT NULL),
            'oauth_client_secret_envelopes',(SELECT count(*) FROM oauth_clients WHERE secret_envelope IS NOT NULL),
            'api_resource_secret_envelopes',(SELECT count(*) FROM api_resources WHERE secret_envelope IS NOT NULL))
         FROM kek_policy p WHERE p.singleton",
    )
    .fetch_one(db)
    .await?)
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

    let envelopes = read_envelopes(&mut tx, EnvelopeRead::ForUpdate).await?;
    let decoy = passkey_decoy(&mut tx, keys, current).await?;
    let target = if retry {
        None
    } else {
        remember(&mut tx, keys, to).await?;
        Some(to)
    };
    let (signing, domains, oauth_clients, api_resources) =
        process_envelopes(&mut tx, keys, current, target, envelopes).await?;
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
                "{from}->{to}; revision={next_revision}; signing={signing}; domain_txt={domains}; oauth_client_secrets={oauth_clients}; api_resource_secrets={api_resources}"
            ),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(
        json!({"version":to,"revision":next_revision,"signing_envelopes":signing,"domain_txt_envelopes":domains,
            "oauth_client_secret_envelopes":oauth_clients,"api_resource_secret_envelopes":api_resources,"changed":!retry}),
    )
}

struct Envelopes {
    domains: Vec<(Uuid, String, i32, Vec<u8>)>,
    signing: Vec<(Uuid, Uuid, i32, Vec<u8>)>,
    oauth_clients: Vec<SecretEnvelope>,
    api_resources: Vec<SecretEnvelope>,
}

enum EnvelopeRead {
    Snapshot,
    ForUpdate,
}

async fn read_envelopes(tx: &mut Tx<'_>, mode: EnvelopeRead) -> Result<Envelopes> {
    // Project writers lock the project before updating any of its child rows.
    // The stored version defaults to 1 even when there is no domain envelope.
    let (project_filter, lock) = match mode {
        EnvelopeRead::Snapshot => ("WHERE domain_txt_envelope IS NOT NULL", ""),
        EnvelopeRead::ForUpdate => ("", "FOR UPDATE"),
    };
    let projects: Vec<(Uuid, Option<String>, Option<i32>, Option<Vec<u8>>)> = sqlx::query_as(
        &format!("SELECT id,host,CASE WHEN domain_txt_envelope IS NOT NULL THEN domain_txt_kek_version END,
                domain_txt_envelope FROM projects {project_filter} ORDER BY id {lock}"),
    )
    .fetch_all(&mut **tx)
    .await?;
    let mut domains = Vec::new();
    for (id, host, version, envelope) in projects {
        match (version, envelope) {
            (None, None) => {}
            (Some(version), Some(envelope)) => {
                domains.push((id, host.ok_or_else(Error::internal)?, version, envelope));
            }
            _ => return Err(Error::internal()),
        }
    }
    let signing: Vec<(Uuid, Uuid, i32, Vec<u8>)> = sqlx::query_as(&format!(
        "SELECT project_id,kid,kek_version,encrypted_key FROM signing_keys
          WHERE encrypted_key IS NOT NULL ORDER BY project_id,kid {lock}"
    ))
    .fetch_all(&mut **tx)
    .await?;
    let oauth_clients: Vec<SecretEnvelope> = sqlx::query_as(&format!(
        "SELECT project_id,id,secret_revision,secret_kek_version,secret_envelope FROM oauth_clients
         WHERE secret_envelope IS NOT NULL ORDER BY project_id,id {lock}"
    ))
    .fetch_all(&mut **tx)
    .await?;
    let api_resources: Vec<SecretEnvelope> = sqlx::query_as(&format!(
        "SELECT project_id,id,secret_revision,secret_kek_version,secret_envelope FROM api_resources
         WHERE secret_envelope IS NOT NULL ORDER BY project_id,id {lock}"
    ))
    .fetch_all(&mut **tx)
    .await?;
    Ok(Envelopes {
        domains,
        signing,
        oauth_clients,
        api_resources,
    })
}

async fn process_envelopes(
    tx: &mut Tx<'_>,
    keys: &Keyring,
    current: i32,
    target: Option<i32>,
    envelopes: Envelopes,
) -> Result<(i64, i64, i64, i64)> {
    let Envelopes {
        domains,
        signing,
        oauth_clients,
        api_resources,
    } = envelopes;
    let from = keys.key(current)?;
    let to = target
        .map(|version| keys.key(version).map(|key| (version, key)))
        .transpose()?;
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
    for (purpose, table, rows) in [
        (SecretPurpose::OAuthClient, "oauth_clients", &oauth_clients),
        (SecretPurpose::ApiResource, "api_resources", &api_resources),
    ] {
        for row in rows {
            if row.secret_kek_version != current {
                return Err(Error::conflict("kek_envelope_version_mismatch"));
            }
            let ctx = SecretContext {
                purpose,
                project: row.project_id,
                id: row.id,
                revision: row.secret_revision,
            };
            let clear = security::open_secret(from, current, ctx, &row.secret_envelope)?;
            if let Some((version, key)) = to {
                let wrapped = security::seal_secret(key, version, ctx, &clear)?;
                sqlx::query(&format!(
                    "UPDATE {table} SET secret_kek_version=$3,secret_envelope=$4
                     WHERE project_id=$1 AND id=$2"
                ))
                .bind(row.project_id)
                .bind(row.id)
                .bind(version)
                .bind(wrapped)
                .execute(&mut **tx)
                .await?;
            }
        }
    }
    Ok((
        signing.len() as i64,
        domains.len() as i64,
        oauth_clients.len() as i64,
        api_resources.len() as i64,
    ))
}

#[derive(sqlx::FromRow)]
struct SecretEnvelope {
    project_id: Uuid,
    id: Uuid,
    secret_revision: Uuid,
    secret_kek_version: i32,
    secret_envelope: Vec<u8>,
}
