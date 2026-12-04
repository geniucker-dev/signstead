use crate::*;
use axum::{
    extract::{Extension, Path},
    routing::post,
};

pub(crate) fn router() -> Router<App> {
    Router::new()
        .route("/api/project/admin/applications", get(list).post(create))
        .route(
            "/api/project/admin/applications/{application}",
            get(detail).patch(update).delete(remove),
        )
        .route(
            "/api/project/admin/applications/{application}/disconnect",
            post(disconnect_admin),
        )
}

pub(crate) fn member_router() -> Router<App> {
    Router::new().route(
        "/api/project/authorization/disconnect",
        post(disconnect_member),
    )
}

pub(crate) async fn configuration(
    tx: &mut Tx<'_>,
    project: Uuid,
    id: Option<Uuid>,
    associations: &[Value],
    resource_connections: &[Value],
) -> Result<Vec<Value>> {
    let mut clients: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',c.id,'name',c.name,'enabled',c.enabled,'revision',c.revision,
            'oidc_enabled',c.oidc_enabled,'dynamic',c.dynamic,'launch_url',c.launch_url,'login_uri',c.launch_url,
            'client_type',c.client_type,'token_auth_method',c.token_auth_method,'consent_mode',c.consent_mode,
            'allow_no_pkce',c.allow_no_pkce,
            'secret_revision',c.secret_revision,'secret_retrievable',c.secret_envelope IS NOT NULL,
            'previous_secret_expires_at',CASE WHEN c.previous_secret_expires_at>clock_timestamp() THEN c.previous_secret_expires_at END,
            'redirect_uri',redirects.uris[1],'redirect_uris',redirects.uris)
         FROM oauth_clients c CROSS JOIN LATERAL (SELECT ARRAY(SELECT uri FROM client_redirect_uris
             WHERE project_id=c.project_id AND client_id=c.id ORDER BY uri) AS uris) redirects
         WHERE c.project_id=$1 AND (NOT c.dynamic OR c.dynamic_approved)
           AND ($2::uuid IS NULL OR c.id=$2) ORDER BY lower(c.name),c.id",
    ).bind(project).bind(id).fetch_all(&mut **tx).await?;
    let website_connections = website_connections(tx, project, None, id).await?;
    let connections = project_admin::group_by_id(
        website_connections.iter().chain(resource_connections),
        "client_id",
    );
    let resource_clients = project_admin::group_by_id(associations, "id");
    for client in &mut clients {
        let id = client["id"].as_str().unwrap_or_default();
        let associated_connections = json!(connections.get(id).map_or(&[][..], Vec::as_slice));
        let grants: Vec<_> = resource_clients
            .get(id)
            .into_iter()
            .flatten()
            .map(|entry| {
                json!({
                    "resource_id":entry["resource_id"],"resource_name":entry["resource_name"],
                    "resource_uri":entry["resource_uri"],"scopes":entry["scopes"],
                    "allow_offline":entry["allow_offline"]
                })
            })
            .collect();
        client["connections"] = associated_connections;
        client["resource_grants"] = json!(grants);
    }
    Ok(clients)
}

async fn read(
    app: &App,
    headers: &HeaderMap,
    row: &Project,
    id: Option<Uuid>,
) -> Result<Vec<Value>> {
    let (mut tx, _) = project_admin::read(app, headers, row).await?;
    let associations = mcp::admin::associations(&mut tx, row.id, None, id).await?;
    let connections = mcp::admin::connections(&mut tx, row.id, None, id).await?;
    let result = configuration(&mut tx, row.id, id, &associations, &connections).await?;
    tx.commit().await?;
    Ok(result)
}

async fn list(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
) -> Result<Json<Value>> {
    Ok(Json(
        json!({"applications":read(&app,&headers,&row,None).await?}),
    ))
}

async fn detail(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    read(&app, &headers, &row, Some(id))
        .await?
        .into_iter()
        .next()
        .map(Json)
        .ok_or_else(Error::missing)
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ClientType {
    #[default]
    ConfidentialWeb,
    NativePublic,
}

pub(crate) fn enabled() -> bool {
    true
}

#[derive(Deserialize)]
struct ResourceGrant {
    resource_id: Uuid,
    scopes: Vec<String>,
    #[serde(default)]
    allow_offline: bool,
}

#[derive(Deserialize)]
struct Create {
    name: String,
    #[serde(default = "enabled")]
    enabled: bool,
    #[serde(default = "enabled")]
    oidc_enabled: bool,
    #[serde(default)]
    client_type: ClientType,
    redirect_uris: Vec<String>,
    launch_url: Option<String>,
    consent_mode: Option<String>,
    token_auth_method: Option<String>,
    #[serde(default)]
    allow_no_pkce: bool,
    #[serde(default)]
    resource_grants: Vec<ResourceGrant>,
}

fn validate_options(
    oidc: bool,
    native: bool,
    method: &str,
    consent: &str,
    allow_no_pkce: bool,
    url: Option<&str>,
) -> Result<()> {
    if !matches!(consent, "implicit" | "explicit")
        || (native && method != "none")
        || (!native && !matches!(method, "client_secret_basic" | "client_secret_post"))
        || (allow_no_pkce && (!oidc || native || method != "client_secret_post"))
        || (!oidc && (url.is_some() || consent != "implicit"))
    {
        return Err(Error::bad("invalid_client"));
    }
    Ok(())
}

pub(crate) fn launch_url(raw: Option<&str>) -> Result<Option<&str>> {
    raw.filter(|value| !value.is_empty())
        .map(|value| {
            security::navigation_https_url(value)?;
            Ok(value)
        })
        .transpose()
}

async fn save_grants(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    grants: &[ResourceGrant],
    actor: AuditActor,
) -> Result<()> {
    let ids: HashSet<_> = grants.iter().map(|grant| grant.resource_id).collect();
    if ids.len() != grants.len() {
        return Err(Error::bad("invalid_application"));
    }
    let ids: Vec<_> = ids.into_iter().collect();
    sqlx::query(
        "DELETE FROM client_resource_access
        WHERE project_id=$1 AND client_id=$2 AND NOT (resource_id=ANY($3))",
    )
    .bind(project)
    .bind(client)
    .bind(&ids)
    .execute(&mut **tx)
    .await?;
    for grant in grants {
        let resource = grant.resource_id;
        let current: Option<(bool, bool)> = sqlx::query_as(
            "SELECT a.allow_offline, EXISTS (SELECT FROM client_resource_scopes s
                WHERE (s.project_id,s.client_id,s.resource_id)=(a.project_id,a.client_id,a.resource_id))
             FROM client_resource_access a WHERE (a.project_id,a.client_id,a.resource_id)=($1,$2,$3)",
        ).bind(project).bind(client).bind(resource).fetch_optional(&mut **tx).await?;
        // A resource scope removal can leave an existing association with no scopes.
        if !grant.scopes.is_empty() || !matches!(current, Some((_, false))) {
            mcp::admin::validate_client_scopes(tx, project, resource, &grant.scopes).await?;
        }
        sqlx::query(
            "INSERT INTO client_resource_access (project_id,client_id,resource_id,allow_offline)
            VALUES ($1,$2,$3,$4) ON CONFLICT (project_id,client_id,resource_id)
            DO UPDATE SET allow_offline=EXCLUDED.allow_offline",
        )
        .bind(project)
        .bind(client)
        .bind(resource)
        .bind(grant.allow_offline)
        .execute(&mut **tx)
        .await?;
        mcp::admin::save_client_scopes(tx, project, resource, client, &grant.scopes).await?;
        if current.is_some() {
            mcp::invalidate_narrowed_requests(tx, project, resource, Some(client)).await?;
        }
        if current.is_some_and(|(allowed, _)| allowed != grant.allow_offline) {
            mcp::admin::record_offline_change(
                tx,
                project,
                client,
                resource,
                grant.allow_offline,
                actor,
            )
            .await?;
        }
    }
    Ok(())
}

async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Create>,
) -> Result<Json<Value>> {
    let native = matches!(input.client_type, ClientType::NativePublic);
    let (mut tx, actor, version) = if native {
        let (tx, actor) = project_admin::write(&app, &headers, &row).await?;
        (tx, actor, None)
    } else {
        let (tx, actor, version) = project_admin::write_with_kek(&app, &headers, &row).await?;
        actor.require_delivery(&headers)?;
        (tx, actor, Some(version))
    };
    let id = Uuid::new_v4();
    let revision = Uuid::new_v4();
    let method = input.token_auth_method.as_deref().unwrap_or(if native {
        "none"
    } else {
        "client_secret_basic"
    });
    let consent = input.consent_mode.as_deref().unwrap_or("implicit");
    let url = launch_url(input.launch_url.as_deref())?;
    let oidc = input.oidc_enabled;
    validate_options(oidc, native, method, consent, input.allow_no_pkce, url)?;
    if !oidc && input.resource_grants.is_empty() {
        return Err(Error::bad("invalid_application"));
    }
    let secret = version
        .map(|version| {
            security::SealedSecret::generate(
                app.0.keys.key(version)?,
                version,
                security::SecretPurpose::OAuthClient,
                row.id,
                id,
            )
        })
        .transpose()?;
    let secret_revision = secret.as_ref().map(|secret| secret.revision);
    sqlx::query(
        "INSERT INTO oauth_clients (project_id,id,name,enabled,revision,oidc_enabled,launch_url,
        client_type,token_auth_method,consent_mode,allow_no_pkce,secret_digest,secret_revision,secret_kek_version,secret_envelope)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)",
    )
    .bind(row.id)
    .bind(id)
    .bind(console::label(&input.name)?)
    .bind(input.enabled)
    .bind(revision)
    .bind(oidc)
    .bind(url)
    .bind(if native {
        "native_public"
    } else {
        "confidential_web"
    })
    .bind(method)
    .bind(consent)
    .bind(input.allow_no_pkce)
    .bind(secret.as_ref().map(|secret| secret.digest.as_slice()))
    .bind(secret_revision)
    .bind(version)
    .bind(secret.as_ref().map(|secret| secret.envelope.as_slice()))
    .execute(&mut *tx)
    .await?;
    redirect_uris::replace(&mut tx, &app, &row, id, native, &input.redirect_uris).await?;
    save_grants(
        &mut tx,
        row.id,
        id,
        &input.resource_grants,
        actor.audit(row.id),
    )
    .await?;
    let kind = if oidc { "website" } else { "mcp-client" };
    audit(
        &mut tx,
        Some(row.id),
        actor.audit(row.id),
        if oidc {
            "application.created"
        } else {
            "mcp.client_registered"
        },
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id,"revision":revision,"credential_id":id,
        "secret_revision":secret_revision,"secret_retrievable":secret_revision.is_some(),
        "kind":kind,"token_endpoint_auth_method":method})))
}

#[derive(sqlx::FromRow)]
struct Application {
    name: String,
    launch_url: Option<String>,
    enabled: bool,
    revision: Uuid,
    oidc_enabled: bool,
    native: bool,
    token_auth_method: String,
    consent_mode: String,
    allow_no_pkce: bool,
}

async fn load(tx: &mut Tx<'_>, project: Uuid, id: Uuid) -> Result<Application> {
    sqlx::query_as("SELECT name,launch_url,enabled,revision,oidc_enabled,client_type='native_public' AS native,
        token_auth_method,consent_mode,allow_no_pkce FROM oauth_clients
        WHERE project_id=$1 AND id=$2 AND (NOT dynamic OR dynamic_approved)")
        .bind(project).bind(id).fetch_optional(&mut **tx).await?.ok_or_else(Error::missing)
}

pub(crate) fn check_revision(actual: Uuid, expected: Uuid) -> Result<()> {
    if actual != expected {
        return Err(Error::conflict("application_changed"));
    }
    Ok(())
}

#[derive(Deserialize)]
struct Update {
    revision: Uuid,
    name: Option<String>,
    #[serde(default, deserialize_with = "nullable_string")]
    launch_url: Option<Option<String>>,
    enabled: Option<bool>,
    redirect_uris: Option<Vec<String>>,
    consent_mode: Option<String>,
    token_auth_method: Option<String>,
    allow_no_pkce: Option<bool>,
    resource_grants: Option<Vec<ResourceGrant>>,
}

pub(crate) fn nullable_string<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> std::result::Result<Option<Option<String>>, D::Error> {
    Option::<String>::deserialize(input).map(Some)
}

async fn update(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
    Json(input): Json<Update>,
) -> Result<Json<Value>> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    let current = load(&mut tx, project, id).await?;
    check_revision(current.revision, input.revision)?;
    let name = console::label(input.name.as_deref().unwrap_or(&current.name))?;
    let url = match input.launch_url.as_ref() {
        Some(url) => launch_url(url.as_deref())?,
        None => current.launch_url.as_deref(),
    };
    let enabled = input.enabled.unwrap_or(current.enabled);
    let method = input
        .token_auth_method
        .as_deref()
        .unwrap_or(&current.token_auth_method);
    let consent = input
        .consent_mode
        .as_deref()
        .unwrap_or(&current.consent_mode);
    let allow_no_pkce = input.allow_no_pkce.unwrap_or(current.allow_no_pkce);
    validate_options(
        current.oidc_enabled,
        current.native,
        method,
        consent,
        allow_no_pkce,
        url,
    )?;
    let revision = Uuid::new_v4();
    sqlx::query(
        "UPDATE oauth_clients SET name=$3,launch_url=$4,enabled=$5,revision=$6,
        token_auth_method=$7,consent_mode=$8,allow_no_pkce=$9 WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(id)
    .bind(name)
    .bind(url)
    .bind(enabled)
    .bind(revision)
    .bind(method)
    .bind(consent)
    .bind(allow_no_pkce)
    .execute(&mut *tx)
    .await?;
    if let Some(uris) = &input.redirect_uris {
        redirect_uris::replace(&mut tx, &app, &row, id, current.native, uris).await?;
    }
    if let Some(grants) = input.resource_grants {
        save_grants(&mut tx, project, id, &grants, actor.audit(project)).await?;
        mcp::narrow(
            &mut tx,
            project,
            mcp::NarrowTarget::Client { id, resource: None },
        )
        .await?;
    }
    if !enabled {
        mcp::admin::revoke_runtime(&mut tx, project, id, false).await?;
    }
    if current.oidc_enabled {
        if !enabled || (current.consent_mode == "implicit" && consent == "explicit") {
            website_access::disconnect(&mut tx, project, id, None).await?;
        } else if current.allow_no_pkce && !allow_no_pkce {
            for table in ["authorizations", "authorization_codes"] {
                sqlx::query(&format!("DELETE FROM {table} WHERE project_id=$1 AND client_id=$2 AND request->>'code_challenge' IS NULL"))
                    .bind(project).bind(id).execute(&mut *tx).await?;
            }
        }
    }
    let action = if current.oidc_enabled {
        "application.updated"
    } else if current.enabled != enabled {
        if enabled {
            "mcp.client_enabled"
        } else {
            "mcp.client_disabled"
        }
    } else {
        "mcp.client_updated"
    };
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        action,
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id,"revision":revision})))
}

#[derive(Deserialize)]
pub(crate) struct Revision {
    pub(crate) revision: Uuid,
}

async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
    Json(input): Json<Revision>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let current = load(&mut tx, row.id, id).await?;
    check_revision(current.revision, input.revision)?;
    sqlx::query("DELETE FROM oauth_clients WHERE project_id=$1 AND id=$2")
        .bind(row.id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        Some(row.id),
        actor.audit(row.id),
        if current.oidc_enabled {
            "application.deleted"
        } else {
            "mcp.client_deleted"
        },
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
pub(crate) async fn website_connections(
    tx: &mut Tx<'_>,
    project: Uuid,
    member: Option<Uuid>,
    client: Option<Uuid>,
) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('kind','website','id',w.client_id,
        'client_id',w.client_id,'user_id',w.user_id,'client',c.name,'client_type',c.client_type,'member',u.email,'scopes',w.scopes,
        'approved_at',w.approved_at)
        FROM website_consents w JOIN oauth_clients c ON (c.project_id,c.id)=(w.project_id,w.client_id)
        JOIN project_users u ON (u.project_id,u.id)=(w.project_id,w.user_id)
        WHERE w.project_id=$1 AND ($2::uuid IS NULL OR w.user_id=$2)
          AND ($3::uuid IS NULL OR w.client_id=$3) ORDER BY c.name,u.email,w.client_id")
        .bind(project).bind(member).bind(client).fetch_all(&mut **tx).await?)
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum ConnectionKind {
    Website,
    Resource,
}

#[derive(Deserialize)]
struct DisconnectAdmin {
    id: Uuid,
    kind: Option<ConnectionKind>,
}

async fn disconnect_admin(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
    Json(input): Json<DisconnectAdmin>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    let current = load(&mut tx, project, id).await?;
    let resource = matches!(input.kind, Some(ConnectionKind::Resource));
    let website = current.oidc_enabled && !resource && sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM website_consents WHERE (project_id,client_id,user_id)=($1,$2,$3))",
    ).bind(project).bind(id).bind(input.id).fetch_one(&mut *tx).await?;
    if website {
        website_access::disconnect(&mut tx, project, id, Some(input.id)).await?;
    }
    let action = if website {
        "oidc.connection_revoked"
    } else if !matches!(input.kind, Some(ConnectionKind::Website))
        && mcp::disconnect_grant(&mut tx, project, input.id, None, None, Some(id)).await?
    {
        "mcp.connection_revoked"
    } else {
        return Err(Error::missing());
    };
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        action,
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct DisconnectMember {
    id: Uuid,
    account_id: Uuid,
}
async fn disconnect_member(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<DisconnectMember>,
) -> Result<StatusCode> {
    let mut tx = project::changing_session(&app, &project).await?;
    let (user, _) = project::session(&mut tx, &headers, project.id)
        .await?
        .ok_or_else(Error::unauthorized)?;
    if user != input.account_id {
        return Err(Error::conflict("authorization_account_changed"));
    }
    project::require_recent(&mut tx, &headers, project.id).await?;
    if !website_access::disconnect(&mut tx, project.id, input.id, Some(user)).await? {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::project(project.id, user),
        "oidc.connection_revoked",
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_url_is_independent_and_optional() {
        assert_eq!(
            launch_url(Some("https://portal.example.org/start")).unwrap(),
            Some("https://portal.example.org/start")
        );
        assert_eq!(launch_url(None).unwrap(), None);
        assert_eq!(launch_url(Some("")).unwrap(), None);
        assert!(launch_url(Some("http://portal.example.org/start")).is_err());
    }
}
