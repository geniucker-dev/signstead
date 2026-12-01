use crate::*;
use axum::{
    extract::{Extension, Path},
    routing::{get, patch, post},
};

const WEBSITE: redirect_uris::Kind = redirect_uris::Kind::Website;
const RESOURCE_CLIENT: redirect_uris::Kind = redirect_uris::Kind::ResourceClient;

pub(crate) fn router() -> Router<App> {
    Router::new()
        .route("/api/project/admin/applications", get(list).post(create))
        .route(
            "/api/project/admin/applications/{application}",
            get(detail).patch(update).delete(remove),
        )
        .route(
            "/api/project/admin/applications/{application}/resource/clients",
            post(create_resource_client),
        )
        .route(
            "/api/project/admin/applications/{application}/resource/clients/{client}",
            patch(update_resource_client).delete(remove_resource_client),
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

pub(crate) async fn website_configuration(tx: &mut Tx<'_>, project: Uuid) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',c.id,'application_id',a.id,'name',a.name,'enabled',a.enabled,
        'revision',a.revision,'launch_url',a.launch_url,'login_uri',a.launch_url,'consent_mode',c.consent_mode,'client_type',c.client_type,
        'secret_revision',CASE WHEN c.secret_digest IS NOT NULL THEN COALESCE(c.secret_revision,c.id) END,
        'previous_secret_expires_at',CASE WHEN c.previous_secret_expires_at>clock_timestamp() THEN c.previous_secret_expires_at END,
        'redirect_uri',redirects.uris[1],'redirect_uris',redirects.uris,
        'token_auth_method',c.token_auth_method,'allow_no_pkce',c.allow_no_pkce)
        FROM clients c JOIN applications a ON (a.project_id,a.id)=(c.project_id,c.application_id)
        CROSS JOIN LATERAL (SELECT ARRAY(SELECT uri FROM website_redirect_uris
            WHERE project_id=c.project_id AND client_id=c.id ORDER BY uri) AS uris) redirects
        WHERE c.project_id=$1 ORDER BY a.name,c.id")
        .bind(project).fetch_all(&mut **tx).await?)
}

pub(crate) async fn configuration(
    tx: &mut Tx<'_>,
    project: Uuid,
    websites: &[Value],
    mcp: &Value,
) -> Result<Vec<Value>> {
    let consents = website_connections(tx, project, None).await?;
    let objects = |key: &str| mcp[key].as_array().into_iter().flatten();
    let mut result = Vec::new();
    for website in websites {
        let connections: Vec<_> = consents
            .iter()
            .filter(|entry| entry["client_id"] == website["id"])
            .collect();
        result.push(json!({"id":website["application_id"],"type":"oidc","name":website["name"],
            "launch_url":website["launch_url"],"enabled":website["enabled"],"revision":website["revision"],
            "oidc":website,"connections":connections}));
    }
    for resource in objects("resources") {
        let clients: Vec<_> = objects("clients")
            .filter(|client| client["resource_id"] == resource["id"])
            .collect();
        let connections: Vec<_> = objects("connections")
            .filter(|entry| entry["resource_id"] == resource["id"])
            .collect();
        let sources: Vec<_> = objects("sources")
            .filter(|entry| entry["resource_id"] == resource["id"])
            .collect();
        result.push(json!({"id":resource["application_id"],"type":"resource","name":resource["name"],
            "launch_url":resource["launch_url"],"enabled":resource["enabled"],"revision":resource["revision"],
            "resource":resource,"clients":clients,"connections":connections,"sources":sources}));
    }
    result.sort_by(|a, b| {
        a["name"]
            .as_str()
            .cmp(&b["name"].as_str())
            .then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
    });
    Ok(result)
}

async fn read(app: &App, headers: &HeaderMap, row: &Project) -> Result<Vec<Value>> {
    let (mut tx, _) = project_admin::read(app, headers, row).await?;
    let project = row.id;
    let websites = website_configuration(&mut tx, project).await?;
    let mcp = mcp::admin::configuration(&mut tx, project).await?;
    let result = configuration(&mut tx, project, &websites, &mcp).await?;
    tx.commit().await?;
    Ok(result)
}

async fn list(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
) -> Result<Json<Value>> {
    Ok(Json(
        json!({"applications":read(&app,&headers,&row).await?}),
    ))
}

async fn detail(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
) -> Result<Json<Value>> {
    read(&app, &headers, &row)
        .await?
        .into_iter()
        .find(|value| value["id"] == id.to_string())
        .map(Json)
        .ok_or_else(Error::missing)
}

#[derive(Clone, Copy, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ClientType {
    #[default]
    ConfidentialWeb,
    NativePublic,
}
impl ClientType {
    pub(crate) fn native(self) -> bool {
        matches!(self, Self::NativePublic)
    }

    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::ConfidentialWeb => "confidential_web",
            Self::NativePublic => "native_public",
        }
    }
}

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
enum CreateKind {
    Oidc(WebsiteInput),
    Resource {
        uri: String,
        scopes: Vec<mcp::admin::ScopeDefinition>,
    },
}

#[derive(Deserialize)]
struct Create {
    name: String,
    launch_url: Option<String>,
    #[serde(default = "enabled")]
    enabled: bool,
    #[serde(flatten)]
    kind: CreateKind,
}

fn enabled() -> bool {
    true
}

#[derive(Deserialize)]
pub(crate) struct WebsiteInput {
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub client_type: ClientType,
    pub token_auth_method: Option<String>,
    pub consent_mode: Option<String>,
    #[serde(default)]
    pub allow_no_pkce: bool,
}

fn website_options(native: bool, method: &str, consent: &str, allow_no_pkce: bool) -> Result<()> {
    if !matches!(consent, "implicit" | "explicit")
        || (native && (method != "none" || allow_no_pkce))
        || (!native && !matches!(method, "client_secret_basic" | "client_secret_post"))
        || (allow_no_pkce && method != "client_secret_post")
    {
        return Err(Error::bad("invalid_client"));
    }
    Ok(())
}

fn launch_url(raw: Option<&str>) -> Result<Option<&str>> {
    raw.filter(|value| !value.is_empty())
        .map(|value| {
            security::navigation_https_url(value)?;
            Ok(value)
        })
        .transpose()
}

pub(crate) async fn client_id(tx: &mut Tx<'_>, project: Uuid) -> Result<Uuid> {
    loop {
        let id = Uuid::new_v4();
        let taken: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM clients WHERE project_id=$1 AND id=$2
               UNION ALL SELECT 1 FROM mcp_clients WHERE project_id=$1 AND id=$2)",
        )
        .bind(project)
        .bind(id)
        .fetch_one(&mut **tx)
        .await?;
        if !taken {
            return Ok(id);
        }
    }
}

pub(crate) async fn insert_parent(
    tx: &mut Tx<'_>,
    project: Uuid,
    name: &str,
    url: Option<&str>,
    enabled: bool,
) -> Result<(Uuid, Uuid)> {
    let (id, revision) = (Uuid::new_v4(), Uuid::new_v4());
    sqlx::query("INSERT INTO applications (project_id,id,name,launch_url,enabled,revision) VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(project).bind(id).bind(console::label(name)?).bind(launch_url(url)?).bind(enabled).bind(revision)
        .execute(&mut **tx).await?;
    Ok((id, revision))
}

pub(crate) async fn insert_website(
    tx: &mut Tx<'_>,
    app: &App,
    project: &Project,
    input: WebsiteInput,
    application: Uuid,
) -> Result<(Uuid, Option<String>)> {
    let native = input.client_type.native();
    let method = input.token_auth_method.as_deref().unwrap_or(if native {
        "none"
    } else {
        "client_secret_basic"
    });
    let consent = input.consent_mode.as_deref().unwrap_or("implicit");
    website_options(native, method, consent, input.allow_no_pkce)?;
    let id = client_id(tx, project.id).await?;
    let secret = (!native).then(security::token);
    sqlx::query("INSERT INTO clients (project_id,id,application_id,client_type,token_auth_method,consent_mode,allow_no_pkce,secret_digest)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8)")
        .bind(project.id).bind(id).bind(application).bind(input.client_type.name()).bind(method)
        .bind(consent).bind(input.allow_no_pkce).bind(secret.as_deref().map(security::digest)).execute(&mut **tx).await?;
    redirect_uris::replace(tx, app, project, WEBSITE, id, native, &input.redirect_uris).await?;
    Ok((id, secret))
}

async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Create>,
) -> Result<Json<Value>> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    if !matches!(&input.kind, CreateKind::Oidc(oidc) if matches!(oidc.client_type, ClientType::NativePublic))
    {
        actor.require_delivery(&headers)?;
    }
    let (id, revision) = insert_parent(
        &mut tx,
        project,
        &input.name,
        input.launch_url.as_deref(),
        input.enabled,
    )
    .await?;
    let (child, secret, kind) = match input.kind {
        CreateKind::Oidc(oidc) => {
            let (child, secret) = insert_website(&mut tx, &app, &row, oidc, id).await?;
            (child, secret, "website")
        }
        CreateKind::Resource { uri, scopes } => {
            let (child, secret) =
                mcp::admin::insert_resource(&mut tx, project, id, &uri, &scopes).await?;
            (child, Some(secret), "mcp-resource")
        }
    };
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        "application.created",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":id,"revision":revision,"credential_id":child,"secret":secret,"kind":kind}),
    ))
}

#[derive(sqlx::FromRow)]
struct Application {
    name: String,
    launch_url: Option<String>,
    enabled: bool,
    revision: Uuid,
    website: Option<Uuid>,
    resource: Option<Uuid>,
}
async fn load(tx: &mut Tx<'_>, project: Uuid, id: Uuid) -> Result<Application> {
    Ok(sqlx::query_as("SELECT a.name,a.launch_url,a.enabled,a.revision,c.id AS website,r.id AS resource
        FROM applications a LEFT JOIN clients c ON (c.project_id,c.application_id)=(a.project_id,a.id)
        LEFT JOIN mcp_resources r ON (r.project_id,r.application_id)=(a.project_id,a.id)
        WHERE a.project_id=$1 AND a.id=$2")
        .bind(project).bind(id).fetch_optional(&mut **tx).await?.ok_or_else(Error::missing)?)
}

pub(crate) fn check_revision(actual: Uuid, expected: Uuid) -> Result<()> {
    if actual != expected {
        return Err(Error::conflict("application_changed"));
    }
    Ok(())
}

async fn load_resource(tx: &mut Tx<'_>, project: Uuid, id: Uuid, revision: Uuid) -> Result<Uuid> {
    let current = load(tx, project, id).await?;
    check_revision(current.revision, revision)?;
    current.resource.ok_or_else(Error::missing)
}

pub(crate) async fn bump_resource_revision(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
) -> Result<()> {
    sqlx::query(
        "UPDATE applications a SET revision=gen_random_uuid()
        FROM mcp_resources r WHERE (a.project_id,a.id)=(r.project_id,r.application_id)
        AND r.project_id=$1 AND r.id=$2",
    )
    .bind(project)
    .bind(resource)
    .execute(&mut **tx)
    .await?;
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
    scopes: Option<Vec<mcp::admin::ScopeDefinition>>,
}
fn nullable_string<'de, D: serde::Deserializer<'de>>(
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
    let revision = Uuid::new_v4();
    sqlx::query("UPDATE applications SET name=$3,launch_url=$4,enabled=$5,revision=$6 WHERE project_id=$1 AND id=$2")
        .bind(project).bind(id).bind(name).bind(url).bind(enabled).bind(revision).execute(&mut *tx).await?;
    if let Some(client) = current.website {
        if input.scopes.is_some() {
            return Err(Error::bad("invalid_application"));
        }
        let (native, old_method, old_consent, old_pkce): (bool, String, String, bool) =
            sqlx::query_as(
                "SELECT client_type='native_public',token_auth_method,consent_mode,allow_no_pkce
            FROM clients WHERE project_id=$1 AND id=$2",
            )
            .bind(project)
            .bind(client)
            .fetch_one(&mut *tx)
            .await?;
        let method = input.token_auth_method.as_deref().unwrap_or(&old_method);
        let consent = input.consent_mode.as_deref().unwrap_or(&old_consent);
        let allow_no_pkce = input.allow_no_pkce.unwrap_or(old_pkce);
        website_options(native, method, consent, allow_no_pkce)?;
        sqlx::query("UPDATE clients SET token_auth_method=$3,consent_mode=$4,allow_no_pkce=$5 WHERE project_id=$1 AND id=$2")
            .bind(project).bind(client).bind(method).bind(consent).bind(allow_no_pkce).execute(&mut *tx).await?;
        if let Some(uris) = &input.redirect_uris {
            redirect_uris::replace(&mut tx, &app, &row, WEBSITE, client, native, uris).await?;
        }
        if !enabled || (old_consent == "implicit" && consent == "explicit") {
            website_access::disconnect(&mut tx, project, client, None).await?;
        } else if old_pkce && !allow_no_pkce {
            for table in ["authorizations", "authorization_codes"] {
                sqlx::query(&format!("DELETE FROM {table} WHERE project_id=$1 AND client_id=$2 AND request->>'code_challenge' IS NULL"))
                    .bind(project).bind(client).execute(&mut *tx).await?;
            }
        }
    } else if let Some(resource) = current.resource {
        if input.redirect_uris.is_some()
            || input.token_auth_method.is_some()
            || input.consent_mode.is_some()
            || input.allow_no_pkce.is_some()
        {
            return Err(Error::bad("invalid_application"));
        }
        if let Some(scopes) = input.scopes {
            mcp::admin::save_scopes(&mut tx, project, resource, &scopes).await?;
            mcp::invalidate_narrowed_requests(&mut tx, project, resource, None).await?;
            mcp::narrow(&mut tx, project).await?;
        }
        if !enabled {
            mcp::admin::revoke_runtime(&mut tx, project, resource, true).await?;
        }
    }
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        "application.updated",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id,"revision":revision})))
}

#[derive(Deserialize)]
struct Revision {
    revision: Uuid,
}

async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
    Json(input): Json<Revision>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    check_revision(load(&mut tx, project, id).await?.revision, input.revision)?;
    sqlx::query("DELETE FROM applications WHERE project_id=$1 AND id=$2")
        .bind(project)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        "application.deleted",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(crate) struct ResourceClient {
    pub name: String,
    pub redirect_uris: Vec<String>,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub allow_offline: bool,
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(default)]
    pub client_type: ClientType,
}
pub(crate) async fn insert_resource_client(
    tx: &mut Tx<'_>,
    app: &App,
    project: &Project,
    resource: Uuid,
    input: ResourceClient,
) -> Result<(Uuid, Option<String>)> {
    let native = input.client_type.native();
    let secret = (!native).then(security::token);
    let id = client_id(tx, project.id).await?;
    mcp::admin::validate_client_scopes(tx, project.id, resource, &input.scopes).await?;
    sqlx::query("INSERT INTO mcp_clients (project_id,id,resource_id,name,secret_digest,allow_offline,enabled,client_type,token_auth_method)
        VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)")
        .bind(project.id).bind(id).bind(resource).bind(console::label(&input.name)?)
        .bind(secret.as_deref().map(security::digest)).bind(input.allow_offline).bind(input.enabled)
        .bind(input.client_type.name()).bind(if native {"none"} else {"client_secret_basic"}).execute(&mut **tx).await?;
    redirect_uris::replace(
        tx,
        app,
        project,
        RESOURCE_CLIENT,
        id,
        native,
        &input.redirect_uris,
    )
    .await?;
    mcp::admin::save_client_scopes(tx, project.id, resource, id, &input.scopes).await?;
    bump_resource_revision(tx, project.id, resource).await?;
    Ok((id, secret))
}

#[derive(Deserialize)]
struct ResourceClientCreate {
    revision: Uuid,
    #[serde(flatten)]
    client: ResourceClient,
}

async fn create_resource_client(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
    Json(input): Json<ResourceClientCreate>,
) -> Result<Json<Value>> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    if !matches!(input.client.client_type, ClientType::NativePublic) {
        actor.require_delivery(&headers)?;
    }
    let resource = load_resource(&mut tx, project, id, input.revision).await?;
    let (client, secret) =
        insert_resource_client(&mut tx, &app, &row, resource, input.client).await?;
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        "mcp.client_registered",
        &client.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":client,"secret":secret,"kind":"mcp-client","token_endpoint_auth_method":if secret.is_some() {"client_secret_basic"} else {"none"}}),
    ))
}

#[derive(Deserialize)]
struct ResourceClientUpdate {
    revision: Uuid,
    name: Option<String>,
    enabled: Option<bool>,
    redirect_uris: Option<Vec<String>>,
    scopes: Option<Vec<String>>,
    allow_offline: Option<bool>,
}
async fn update_resource_client(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path((id, client)): Path<(Uuid, Uuid)>,
    Json(input): Json<ResourceClientUpdate>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    let resource = load_resource(&mut tx, project, id, input.revision).await?;
    let (native, enabled, was_offline): (bool, bool, bool) = sqlx::query_as(
        "SELECT client_type='native_public',enabled,allow_offline
        FROM mcp_clients WHERE project_id=$1 AND id=$2 AND resource_id=$3",
    )
    .bind(project)
    .bind(client)
    .bind(resource)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    let name = input.name.as_deref().map(console::label).transpose()?;
    let enabled = input.enabled.unwrap_or(enabled);
    let offline = input.allow_offline.unwrap_or(was_offline);
    sqlx::query("UPDATE mcp_clients SET name=COALESCE($3,name),enabled=$4,allow_offline=$5 WHERE project_id=$1 AND id=$2")
        .bind(project).bind(client).bind(name).bind(enabled).bind(offline).execute(&mut *tx).await?;
    if let Some(uris) = input.redirect_uris {
        redirect_uris::replace(&mut tx, &app, &row, RESOURCE_CLIENT, client, native, &uris).await?;
    }
    if let Some(scopes) = input.scopes {
        mcp::admin::validate_client_scopes(&mut tx, project, resource, &scopes).await?;
        mcp::admin::save_client_scopes(&mut tx, project, resource, client, &scopes).await?;
        mcp::invalidate_narrowed_requests(&mut tx, project, resource, Some(client)).await?;
        mcp::narrow(&mut tx, project).await?;
    }
    if !enabled {
        mcp::admin::revoke_runtime(&mut tx, project, client, false).await?;
    } else if was_offline && !offline {
        mcp::admin::revoke_offline(&mut tx, project, client).await?;
    }
    bump_resource_revision(&mut tx, project, resource).await?;
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        "mcp.client_updated",
        &client.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove_resource_client(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path((id, client)): Path<(Uuid, Uuid)>,
    Json(input): Json<Revision>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    let resource = load_resource(&mut tx, project, id, input.revision).await?;
    if sqlx::query("DELETE FROM mcp_clients WHERE project_id=$1 AND id=$2 AND resource_id=$3")
        .bind(project)
        .bind(client)
        .bind(resource)
        .execute(&mut *tx)
        .await?
        .rows_affected()
        == 0
    {
        return Err(Error::missing());
    }
    bump_resource_revision(&mut tx, project, resource).await?;
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        "mcp.client_deleted",
        &client.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn website_connections(
    tx: &mut Tx<'_>,
    project: Uuid,
    member: Option<Uuid>,
) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('kind','website','id',w.client_id,
        'client_id',w.client_id,'user_id',w.user_id,'client',a.name,'member',u.email,'scopes',w.scopes,
        'approved_at',w.approved_at)
        FROM website_consents w JOIN clients c ON (c.project_id,c.id)=(w.project_id,w.client_id)
        JOIN applications a ON (a.project_id,a.id)=(c.project_id,c.application_id)
        JOIN project_users u ON (u.project_id,u.id)=(w.project_id,w.user_id)
        WHERE w.project_id=$1 AND ($2::uuid IS NULL OR w.user_id=$2) ORDER BY a.name,u.email,w.client_id")
        .bind(project).bind(member).fetch_all(&mut **tx).await?)
}

#[derive(Deserialize)]
struct DisconnectAdmin {
    id: Uuid,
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
    let app = load(&mut tx, project, id).await?;
    let (action, found) = if let Some(client) = app.website {
        (
            "oidc.connection_revoked",
            website_access::disconnect(&mut tx, project, client, Some(input.id)).await?,
        )
    } else if let Some(resource) = app.resource {
        (
            "mcp.connection_revoked",
            mcp::disconnect_grant(&mut tx, project, input.id, Some(resource), None).await?,
        )
    } else {
        return Err(Error::missing());
    };
    if !found {
        return Err(Error::missing());
    }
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
