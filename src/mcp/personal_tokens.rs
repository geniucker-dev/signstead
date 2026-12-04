use super::*;
use axum::extract::{ConnectInfo, rejection::JsonRejection};
use rand::{RngCore, rngs::OsRng};
use rsa::{Pkcs1v15Sign, RsaPrivateKey, traits::PublicKeyParts};
use sha2::{Digest, Sha256};
use std::net::{IpAddr, SocketAddr};
use zeroize::Zeroizing;

pub(crate) fn member_router() -> Router<App> {
    Router::new()
        .route("/api/project/personal-tokens", post(issue))
        .route("/api/project/personal-tokens/revoke", post(member_revoke))
}

fn new_id() -> Uuid {
    let mut bytes = [0; 16];
    OsRng.fill_bytes(&mut bytes);
    bytes[..4].copy_from_slice(b"SSPT");
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Uuid::from_bytes(bytes)
}

fn invalid() -> Error {
    Error::bad("invalid_personal_token")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Issue {
    account_id: Uuid,
    resource_id: Uuid,
    name: String,
    scopes: Vec<String>,
    expires_in_days: i64,
    jwt_include_email: bool,
}

#[derive(sqlx::FromRow)]
struct Resource {
    uri: String,
    enabled: bool,
    allow_personal_tokens: bool,
    access_token_format: String,
    jwt_include_email: bool,
}

struct Context {
    session_id: Uuid,
    email: String,
    resource: Resource,
}

async fn member_session(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    project: Uuid,
    account: Uuid,
    require_delivery: bool,
) -> Result<(Uuid, String)> {
    let (user, proof) = project::session(tx, headers, project)
        .await?
        .ok_or_else(Error::unauthorized)?;
    if user != account {
        return Err(Error::conflict("mcp_account_changed"));
    }
    let (session_id, email): (Uuid, String) = sqlx::query_as(
        "SELECT s.id,u.email FROM project_sessions s JOIN project_users u
         ON (s.project_id,s.user_id)=(u.project_id,u.id)
         WHERE s.project_id=$1 AND s.digest=$2",
    )
    .bind(project)
    .bind(proof)
    .fetch_one(&mut **tx)
    .await?;
    if require_delivery || headers.contains_key("x-signstead-delivery-session") {
        security::require_delivery_session(headers, session_id)?;
    }
    project::require_recent(tx, headers, project).await?;
    Ok((session_id, email))
}

// Both callers hold the exclusive project lock, serializing the count and insertion.
async fn preflight(
    tx: &mut Tx<'_>,
    project: Uuid,
    headers: &HeaderMap,
    input: &Issue,
    scopes: &[String],
) -> Result<Context> {
    let (session_id, email) = member_session(tx, headers, project, input.account_id, true).await?;
    let resource: Resource = sqlx::query_as(
        "SELECT uri,enabled,allow_personal_tokens,access_token_format,jwt_include_email
         FROM api_resources WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(input.resource_id)
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(Error::missing)?;
    if !resource.enabled || !resource.allow_personal_tokens {
        return Err(Error::conflict("personal_tokens_disabled"));
    }
    let includes_email = resource.access_token_format == "jwt" && resource.jwt_include_email;
    if input.jwt_include_email != includes_email {
        return Err(Error::conflict("personal_token_disclosure_changed"));
    }
    let authorized: i64 = sqlx::query_scalar(
        "SELECT count(DISTINCT s.scope)
         FROM mcp_user_scope_sources a JOIN mcp_scopes s USING (project_id,resource_id,scope)
         WHERE a.project_id=$1 AND a.resource_id=$2 AND a.user_id=$3 AND s.scope=ANY($4)",
    )
    .bind(project)
    .bind(input.resource_id)
    .bind(input.account_id)
    .bind(scopes)
    .fetch_one(&mut **tx)
    .await?;
    if authorized != scopes.len() as i64 {
        return Err(invalid());
    }
    let member_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp_personal_tokens WHERE project_id=$1 AND user_id=$2
         AND resource_id=$3 AND revoked_at IS NULL AND expires_at>clock_timestamp()",
    )
    .bind(project)
    .bind(input.account_id)
    .bind(input.resource_id)
    .fetch_one(&mut **tx)
    .await?;
    if member_count >= 5 {
        return Err(Error::conflict("personal_token_limit_reached"));
    }
    if resource.access_token_format == "jwt" {
        let project_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mcp_personal_tokens WHERE project_id=$1
             AND kid IS NOT NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()",
        )
        .bind(project)
        .fetch_one(&mut **tx)
        .await?;
        if project_count >= 32 {
            return Err(Error::conflict("project_personal_token_limit_reached"));
        }
    }
    Ok(Context {
        session_id,
        email,
        resource,
    })
}

#[derive(Serialize)]
struct Issued<'a> {
    id: Uuid,
    name: &'a str,
    token: &'a str,
    resource_uri: &'a str,
    access_token_format: &'a str,
    expires_at: Value,
}

async fn issue(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    peer: Option<Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: std::result::Result<Json<Issue>, JsonRejection>,
) -> Result<Response> {
    let Json(input) = body.map_err(|_| invalid())?;
    let name = console::label(&input.name).map_err(|_| invalid())?;
    if !matches!(input.expires_in_days, 7 | 30 | 90)
        || !(1..=24).contains(&input.scopes.len())
        || input.scopes.iter().any(|scope| scope.is_empty())
    {
        return Err(invalid());
    }
    let scopes = operation_scopes(input.scopes.iter().map(String::as_str).collect())
        .filter(|scopes| scopes.len() == input.scopes.len())
        .ok_or_else(invalid)?;

    let mut tx = project::changing_session(&app, &project).await?;
    let ctx = preflight(&mut tx, project.id, &headers, &input, &scopes).await?;
    let iat: i64 =
        sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint")
            .fetch_one(&mut *tx)
            .await?;
    let exp = iat + input.expires_in_days * 86400;
    let id = new_id();
    let (token, digest, jwk) = if ctx.resource.access_token_format == "jwt" {
        tx.commit().await?;
        app.limit(
            Some(project.id),
            "pat.jwt.member",
            &input.account_id.to_string(),
        )?;
        let ip = peer.map_or(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            |Extension(ConnectInfo(addr))| addr.ip(),
        );
        app.limit(None, "pat.jwt.ip", &ip.to_canonical().to_string())?;
        let permit = app
            .0
            .pat_key_slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| Error::busy())?;
        let mut claims = json!({
            "iss":project.origin()?,"sub":input.account_id,"aud":ctx.resource.uri,
            "client_id":id,"iat":iat,"exp":exp,"jti":Uuid::new_v4(),"scope":scopes.join(" ")
        });
        if ctx.resource.jwt_include_email {
            claims["email"] = json!(ctx.email);
            claims["email_verified"] = json!(false);
        }
        let (token, jwk) = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            sign(id, claims)
        })
        .await
        .map_err(|_| Error::internal())??;

        #[cfg(test)]
        {
            let hook = app.0.pat_signed.lock().unwrap().take();
            if let Some((signed, resume)) = hook {
                let _ = signed.send(());
                let _ = resume.await;
            }
        }

        tx = project::changing_session(&app, &project).await?;
        let current = preflight(&mut tx, project.id, &headers, &input, &scopes).await?;
        if current.session_id != ctx.session_id {
            return Err(Error::conflict("security_session_changed"));
        }
        if current.resource.uri != ctx.resource.uri
            || current.resource.access_token_format != "jwt"
            || current.email != ctx.email
        {
            return Err(invalid());
        }
        (token, None, Some(jwk))
    } else {
        let token = Zeroizing::new(security::token());
        let digest = digest(token.as_str());
        (token, Some(digest), None)
    };

    let expires_at: Value = sqlx::query_scalar(
        "INSERT INTO mcp_personal_tokens
         (id,project_id,user_id,resource_id,name,scopes,email_included,token_digest,kid,public_jwk,created_at,expires_at)
         SELECT $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,to_timestamp($11::bigint),to_timestamp($12::bigint)
         WHERE to_timestamp($12::bigint)>clock_timestamp()
         RETURNING to_jsonb(expires_at)",
    )
    .bind(id)
    .bind(project.id)
    .bind(input.account_id)
    .bind(input.resource_id)
    .bind(name)
    .bind(Stored(&scopes))
    .bind(ctx.resource.jwt_include_email)
    .bind(digest)
    .bind(jwk.as_ref().map(|_| id))
    .bind(jwk)
    .bind(iat)
    .bind(exp)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(invalid)?;
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, input.account_id),
        "personal_token.issued",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok((
        oidc::CREDENTIAL_RESPONSE_HEADERS,
        Json(Issued {
            id,
            name,
            token: token.as_str(),
            resource_uri: &ctx.resource.uri,
            access_token_format: &ctx.resource.access_token_format,
            expires_at,
        }),
    )
        .into_response())
}

fn sign(id: Uuid, claims: Value) -> Result<(Zeroizing<String>, Value)> {
    let key = RsaPrivateKey::new(&mut OsRng, 2048).map_err(|_| Error::internal())?;
    let jwk = json!({"kty":"RSA","use":"sig","alg":"RS256","kid":id,
        "n":security::encode(&key.n().to_bytes_be()),"e":security::encode(&key.e().to_bytes_be())});
    let header = json!({"alg":"RS256","typ":"at+jwt","kid":id});
    let encode = |value: &Value| -> Result<String> {
        Ok(security::encode(
            &serde_json::to_vec(value).map_err(|_| Error::internal())?,
        ))
    };
    let mut compact = Zeroizing::new(format!("{}.{}", encode(&header)?, encode(&claims)?));
    // RFC 8017 SHA-256 DigestInfo prefix, followed by the 32-byte message digest.
    const SHA256_PREFIX: [u8; 19] = [
        0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    let mut digest_info = [0; 51];
    digest_info[..SHA256_PREFIX.len()].copy_from_slice(&SHA256_PREFIX);
    digest_info[SHA256_PREFIX.len()..].copy_from_slice(&Sha256::digest(compact.as_bytes()));
    let signature = key
        .sign_with_rng(&mut OsRng, Pkcs1v15Sign::new_unprefixed(), &digest_info)
        .map_err(|_| Error::internal())?;
    compact.push('.');
    compact.push_str(&security::encode(&signature));
    Ok((compact, jwk))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberRevoke {
    id: Uuid,
    account_id: Uuid,
}

async fn member_revoke(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    body: std::result::Result<Json<MemberRevoke>, JsonRejection>,
) -> Result<StatusCode> {
    let Json(input) = body.map_err(|_| invalid())?;
    let mut tx = project::changing_session(&app, &project).await?;
    member_session(&mut tx, &headers, project.id, input.account_id, false).await?;
    revoke_id(
        &mut tx,
        project.id,
        input.id,
        Some(input.account_id),
        AuditActor::project(project.id, input.account_id),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdminRevoke {
    id: Uuid,
}

pub(super) async fn admin_revoke(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    body: std::result::Result<Json<AdminRevoke>, JsonRejection>,
) -> Result<StatusCode> {
    let Json(input) = body.map_err(|_| invalid())?;
    let (mut tx, actor) = project_admin::write(&app, &headers, &project).await?;
    revoke_id(&mut tx, project.id, input.id, None, actor.audit(project.id)).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

const REVOKE: &str = "UPDATE mcp_personal_tokens t SET revoked_at=clock_timestamp(),public_jwk=NULL
    WHERE t.revoked_at IS NULL";

async fn revoke_id(
    tx: &mut Tx<'_>,
    project: Uuid,
    id: Uuid,
    user: Option<Uuid>,
    actor: AuditActor,
) -> Result<()> {
    let changed = sqlx::query_scalar(&format!(
        "{REVOKE} AND project_id=$1 AND id=$2 AND ($3::uuid IS NULL OR user_id=$3) RETURNING id"
    ))
    .bind(project)
    .bind(id)
    .bind(user)
    .fetch_optional(&mut **tx)
    .await?;
    audit_revocation(tx, project, changed, actor).await
}

async fn audit_revocation(
    tx: &mut Tx<'_>,
    project: Uuid,
    id: Option<Uuid>,
    actor: AuditActor,
) -> Result<()> {
    if let Some(id) = id {
        audit(
            tx,
            Some(project),
            actor,
            "personal_token.revoked",
            &id.to_string(),
        )
        .await?;
    }
    Ok(())
}

pub(super) async fn revoke_opaque(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
    token: &str,
) -> Result<()> {
    let changed = sqlx::query_scalar(&format!(
        "{REVOKE} AND project_id=$1 AND resource_id=$2 AND kid IS NULL AND token_digest=$3 RETURNING id"
    ))
    .bind(project).bind(resource).bind(digest(token)).fetch_optional(&mut **tx).await?;
    audit_revocation(tx, project, changed, AuditActor::System).await
}

pub(crate) async fn revoke_member_tokens(tx: &mut Tx<'_>, project: Uuid, user: Uuid) -> Result<()> {
    sqlx::query(&format!("{REVOKE} AND project_id=$1 AND user_id=$2"))
        .bind(project)
        .bind(user)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(super) async fn revoke_resource_tokens(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
) -> Result<()> {
    sqlx::query(&format!("{REVOKE} AND project_id=$1 AND resource_id=$2"))
        .bind(project)
        .bind(resource)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn revoke_project_tokens(tx: &mut Tx<'_>, project: Uuid) -> Result<()> {
    sqlx::query(&format!("{REVOKE} AND project_id=$1"))
        .bind(project)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn revoke_all(tx: &mut Tx<'_>) -> Result<u64> {
    Ok(sqlx::query(REVOKE)
        .execute(&mut **tx)
        .await?
        .rows_affected())
}

const MISSING_SCOPE: &str = "EXISTS (
    SELECT FROM jsonb_array_elements_text(t.scopes) AS wanted(scope)
    WHERE NOT EXISTS (
        SELECT FROM mcp_user_scope_sources a JOIN mcp_scopes s USING (project_id,resource_id,scope)
        WHERE (a.project_id,a.resource_id,a.user_id,s.scope)=(t.project_id,t.resource_id,t.user_id,wanted.scope)
    )
)";

pub(super) async fn revoke_lost_scopes(
    tx: &mut Tx<'_>,
    project: Uuid,
    users: Option<&[Uuid]>,
    resource: Option<Uuid>,
) -> Result<()> {
    sqlx::query(&format!(
        "{REVOKE} AND t.project_id=$1
         AND ($2::uuid[] IS NULL OR t.user_id=ANY($2))
         AND ($3::uuid IS NULL OR t.resource_id=$3) AND {MISSING_SCOPE}"
    ))
    .bind(project)
    .bind(users)
    .bind(resource)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) const LIVE_JOINS: &str = "FROM mcp_personal_tokens t
    JOIN api_resources r ON (r.project_id,r.id)=(t.project_id,t.resource_id)
    JOIN project_users u ON (u.project_id,u.id)=(t.project_id,t.user_id)";

pub(crate) fn live_predicate() -> String {
    format!("t.revoked_at IS NULL AND t.expires_at>clock_timestamp() AND u.disabled_at IS NULL
        AND r.enabled AND r.allow_personal_tokens
        AND ((t.kid IS NULL AND r.access_token_format='opaque')
          OR (t.kid IS NOT NULL AND r.access_token_format='jwt' AND t.email_included=r.jwt_include_email))
        AND NOT {MISSING_SCOPE}")
}

pub(super) async fn introspect(
    tx: &mut Tx<'_>,
    project: &Project,
    resource: Uuid,
    token: &str,
) -> Result<Option<Value>> {
    let found: Option<(Uuid, Uuid, String, Stored<Vec<String>>, i64)> = sqlx::query_as(&format!(
        "SELECT t.id,t.user_id,r.uri,t.scopes,floor(extract(epoch FROM t.expires_at))::bigint
         {LIVE_JOINS} WHERE t.project_id=$1 AND t.resource_id=$2 AND t.token_digest=$3 AND t.kid IS NULL
         AND {}", live_predicate()
    ))
    .bind(project.id).bind(resource).bind(digest(token)).fetch_optional(&mut **tx).await?;
    let Some((id, user, uri, Stored(scopes), exp)) = found else {
        return Ok(None);
    };
    sqlx::query(
        "WITH sampled AS MATERIALIZED (SELECT clock_timestamp() AS used_at)
         UPDATE mcp_personal_tokens t SET last_used_at=sampled.used_at FROM sampled
         WHERE t.id=$1 AND sampled.used_at>=t.created_at AND sampled.used_at<t.expires_at
           AND (t.last_used_at IS NULL OR t.last_used_at<=sampled.used_at-interval '60 seconds')",
    )
    .bind(id)
    .execute(&mut **tx)
    .await?;
    Ok(Some(
        json!({"active":true,"iss":project.origin()?,"aud":uri,"sub":user,
        "client_id":id,"scope":scopes.join(" "),"exp":exp,"token_type":"Bearer"}),
    ))
}

pub(crate) async fn member_resources(
    tx: &mut Tx<'_>,
    project: Uuid,
    user: Uuid,
) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object('id',r.id,'name',r.name,'uri',r.uri,
            'access_token_format',r.access_token_format,'jwt_include_email',r.jwt_include_email,'scopes',allowed.scopes)
         FROM api_resources r
         CROSS JOIN LATERAL (
            SELECT jsonb_agg(jsonb_build_object('name',scope,'description',description) ORDER BY scope COLLATE \"C\") AS scopes
            FROM (
                SELECT s.scope,s.description FROM mcp_scopes s
                WHERE (s.project_id,s.resource_id)=(r.project_id,r.id)
                AND s.scope NOT IN ('openid','profile','email','offline_access')
                AND s.scope COLLATE \"C\" ~ '^[A-Za-z0-9.:_-]{1,64}$'
                AND EXISTS (SELECT FROM mcp_user_scope_sources a
                    WHERE (a.project_id,a.resource_id,a.user_id,a.scope)=(s.project_id,s.resource_id,$2,s.scope))
            ) permitted
         ) allowed
         WHERE r.project_id=$1 AND r.enabled AND r.allow_personal_tokens AND allowed.scopes IS NOT NULL
         ORDER BY lower(r.name),r.id",
    ).bind(project).bind(user).fetch_all(&mut **tx).await?)
}

pub(crate) async fn member_tokens(
    tx: &mut Tx<'_>,
    project: Uuid,
    user: Uuid,
) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(&format!(
        "SELECT jsonb_build_object('id',t.id,'name',t.name,'resource_id',r.id,'resource_name',r.name,
            'resource_uri',r.uri,'access_token_format',CASE WHEN t.kid IS NULL THEN 'opaque' ELSE 'jwt' END,
            'scopes',t.scopes,'created_at',t.created_at,'expires_at',t.expires_at,'last_used_at',t.last_used_at)
         {LIVE_JOINS} WHERE t.project_id=$1 AND t.user_id=$2 AND {}
         ORDER BY t.created_at DESC,t.id", live_predicate(),
    )).bind(project).bind(user).fetch_all(&mut **tx).await?)
}
