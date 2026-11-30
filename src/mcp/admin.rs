use super::*;
use axum::extract::Path;
use console::{active_admin, label};
use url::Url;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/console/projects/{id}/mcp/resources", post(resource))
        .route("/api/console/projects/{id}/mcp/clients", post(client))
        .route("/api/console/projects/{id}/mcp/access", post(access))
        .route("/api/console/projects/{id}/mcp/status", post(status))
        .route("/api/console/projects/{id}/mcp/offline", post(offline))
        .route(
            "/api/console/projects/{id}/mcp/disconnect",
            post(disconnect),
        )
}

pub async fn configuration(tx: &mut Tx<'_>, id: Uuid) -> Result<Value> {
    let resources:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',r.id,'name',r.name,'uri',r.uri,'enabled',r.enabled,
        'secret_revision',COALESCE(r.secret_revision,r.id),'previous_secret_expires_at',CASE WHEN r.previous_secret_expires_at>clock_timestamp() THEN r.previous_secret_expires_at END,
        'scopes',(SELECT jsonb_agg(jsonb_build_object('scope',s.scope,'description',s.description) ORDER BY s.scope)
          FROM mcp_scopes s WHERE (s.project_id,s.resource_id)=(r.project_id,r.id)))
        FROM mcp_resources r WHERE r.project_id=$1 ORDER BY r.name,r.id").bind(id).fetch_all(&mut **tx).await?;
    let clients:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',c.id,'name',c.name,'resource_id',c.resource_id,
        'secret_revision',COALESCE(c.secret_revision,c.id),'previous_secret_expires_at',CASE WHEN c.previous_secret_expires_at>clock_timestamp() THEN c.previous_secret_expires_at END,
        'enabled',c.enabled,'token_endpoint_auth_method',$2::text,'allow_offline',c.allow_offline,'redirect_uri',c.redirect_uri,'scopes',ARRAY(SELECT s.scope FROM mcp_client_scopes s
        WHERE (s.project_id,s.client_id)=(c.project_id,c.id) ORDER BY s.scope))
        FROM mcp_clients c WHERE c.project_id=$1 ORDER BY c.name,c.id").bind(id).bind(TOKEN_AUTH_METHOD).fetch_all(&mut **tx).await?;
    let sources:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('resource_id',resource_id,'scope',scope,
        'kind','member','subject',user_id) FROM mcp_user_scopes WHERE project_id=$1
        UNION ALL SELECT jsonb_build_object('resource_id',resource_id,'scope',scope,'kind','group','subject',group_id)
        FROM mcp_group_scopes WHERE project_id=$1").bind(id).fetch_all(&mut **tx).await?;
    let connections: Vec<Value> = sqlx::query_scalar(
        "SELECT jsonb_build_object('id',g.id,'resource_id',g.resource_id,
        'member',u.email,'client',c.name,'scopes',g.scopes,'offline_until',f.expires_at)
        FROM mcp_grants g JOIN project_users u ON (u.project_id,u.id)=(g.project_id,g.user_id)
        JOIN mcp_clients c ON (c.project_id,c.id)=(g.project_id,g.client_id)
        LEFT JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=(g.project_id,g.id)
            AND f.expires_at>clock_timestamp()
        WHERE g.project_id=$1 ORDER BY u.email,c.name,g.id",
    )
    .bind(id)
    .fetch_all(&mut **tx)
    .await?;
    Ok(json!({"resources":resources,"clients":clients,"sources":sources,"connections":connections}))
}

#[derive(Deserialize)]
struct ScopeDefinition {
    scope: String,
    description: String,
}

#[derive(Deserialize)]
struct Resource {
    name: String,
    uri: String,
    scopes: Vec<ScopeDefinition>,
}

fn exact_url(raw: &str) -> Result<Url> {
    security::website_url(raw).map_err(|_| Error::bad("invalid_mcp_uri"))
}

async fn resource(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Resource>,
) -> Result<Json<Value>> {
    let (mut tx, actor, _) = active_admin(&app, &headers, project, true).await?;
    let name = label(&input.name)?;
    let url = security::mcp_resource_url(&input.uri).map_err(|_| Error::bad("invalid_mcp_uri"))?;
    if url.query().is_some() || input.scopes.is_empty() || input.scopes.len() > 24 {
        return Err(Error::bad("invalid_mcp_resource"));
    }
    let mut definitions = BTreeSet::new();
    for item in &input.scopes {
        if scopes(&item.scope).as_deref() != Some(std::slice::from_ref(&item.scope))
            || !definitions.insert(&item.scope)
        {
            return Err(Error::bad("invalid_mcp_scope"));
        }
        label(&item.description)?;
    }
    let id = Uuid::new_v4();
    let secret = token();
    let registered = sqlx::query(
        "INSERT INTO mcp_resources (project_id,id,name,uri,secret_digest) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT (project_id,uri) DO NOTHING",
    )
    .bind(project)
    .bind(id)
    .bind(name)
    .bind(&input.uri)
    .bind(digest(&secret))
    .execute(&mut *tx)
    .await?;
    if registered.rows_affected() == 0 {
        return Err(Error::conflict("mcp_resource_already_registered"));
    }
    for scope in input.scopes {
        sqlx::query("INSERT INTO mcp_scopes (project_id,resource_id,scope,description) VALUES ($1,$2,$3,$4)")
            .bind(project).bind(id).bind(scope.scope).bind(scope.description.trim()).execute(&mut *tx).await?;
    }
    audit(
        &mut tx,
        Some(project),
        Some(actor),
        "mcp.resource_registered",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id,"secret":secret,"kind":"mcp-resource"})))
}

#[derive(Deserialize)]
struct Client {
    name: String,
    redirect_uri: String,
    resource: Uuid,
    scopes: Vec<String>,
    #[serde(default)]
    allow_offline: bool,
}

async fn client(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Client>,
) -> Result<Json<Value>> {
    let (mut tx, actor, _) = active_admin(&app, &headers, project, true).await?;
    let name = label(&input.name)?;
    let redirect = exact_url(&input.redirect_uri)?;
    if redirect.query_pairs().any(|(key, _)| {
        matches!(
            key.as_ref(),
            "code" | "state" | "iss" | "error" | "error_description"
        )
    }) {
        return Err(Error::bad("invalid_mcp_uri"));
    }
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp_scopes WHERE project_id=$1 AND resource_id=$2 AND scope=ANY($3)",
    )
    .bind(project)
    .bind(input.resource)
    .bind(&input.scopes)
    .fetch_one(&mut *tx)
    .await?;
    if found == 0 || found as usize != input.scopes.len() {
        return Err(Error::bad("invalid_mcp_scope"));
    }
    let id = Uuid::new_v4();
    let secret = token();
    sqlx::query("INSERT INTO mcp_clients (project_id,id,resource_id,name,redirect_uri,secret_digest,allow_offline) VALUES ($1,$2,$3,$4,$5,$6,$7)")
        .bind(project).bind(id).bind(input.resource).bind(name).bind(&input.redirect_uri).bind(digest(&secret)).bind(input.allow_offline).execute(&mut *tx).await?;
    sqlx::query(
        "INSERT INTO mcp_client_scopes (project_id,client_id,resource_id,scope)
        SELECT $1,$2,$3,scope FROM unnest($4::text[]) AS scopes(scope)",
    )
    .bind(project)
    .bind(id)
    .bind(input.resource)
    .bind(input.scopes)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        Some(project),
        Some(actor),
        "mcp.client_registered",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"id":id,"secret":secret,"kind":"mcp-client","token_endpoint_auth_method":TOKEN_AUTH_METHOD}),
    ))
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Member,
    Group,
}

#[derive(Deserialize)]
struct Access {
    resource: Uuid,
    scope: String,
    kind: Kind,
    subject: Uuid,
    allow: bool,
}

async fn access(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Access>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, project, false).await?;
    let (table, column, directory, subject_kind) = match input.kind {
        Kind::Member => (
            "mcp_user_scopes",
            "user_id",
            "project_users",
            audit_log::ScopeSubject::Member,
        ),
        Kind::Group => (
            "mcp_group_scopes",
            "group_id",
            "project_groups",
            audit_log::ScopeSubject::Group,
        ),
    };
    let exists: bool = sqlx::query_scalar(&format!(
        "SELECT EXISTS(SELECT 1 FROM mcp_scopes s JOIN {directory} d USING(project_id)
        WHERE s.project_id=$1 AND s.resource_id=$2 AND s.scope=$3 AND d.id=$4)"
    ))
    .bind(project)
    .bind(input.resource)
    .bind(&input.scope)
    .bind(input.subject)
    .fetch_one(&mut *tx)
    .await?;
    if !exists {
        return Err(Error::missing());
    }
    let statement = if input.allow {
        format!(
            "INSERT INTO {table} (project_id,resource_id,scope,{column}) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING"
        )
    } else {
        format!("DELETE FROM {table} WHERE (project_id,resource_id,scope,{column})=($1,$2,$3,$4)")
    };
    let changed = sqlx::query(&statement)
        .bind(project)
        .bind(input.resource)
        .bind(&input.scope)
        .bind(input.subject)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if changed > 0 {
        if !input.allow {
            narrow(&mut tx, project).await?;
        }
        audit_log::record_scope_change(
            &mut tx,
            project,
            actor,
            input.allow,
            audit_log::ScopeChange {
                resource: input.resource,
                kind: subject_kind,
                subject: input.subject,
                scope: &input.scope,
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Object {
    Resource,
    Client,
}

#[derive(Deserialize)]
struct Status {
    kind: Object,
    id: Uuid,
    enabled: bool,
}

async fn status(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Status>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, project, true).await?;
    let (table, object) = match input.kind {
        Object::Resource => ("mcp_resources", "resource"),
        Object::Client => ("mcp_clients", "client"),
    };
    let found = sqlx::query(&format!(
        "UPDATE {table} SET enabled=$3 WHERE project_id=$1 AND id=$2"
    ))
    .bind(project)
    .bind(input.id)
    .bind(input.enabled)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if found == 0 {
        return Err(Error::missing());
    }
    if !input.enabled {
        sqlx::query(
            "DELETE FROM mcp_requests r USING mcp_clients c
            WHERE (r.project_id,r.client_id)=(c.project_id,c.id) AND r.project_id=$1
            AND CASE WHEN $3 THEN c.resource_id=$2 ELSE c.id=$2 END",
        )
        .bind(project)
        .bind(input.id)
        .bind(matches!(input.kind, Object::Resource))
        .execute(&mut *tx)
        .await?;
        narrow(&mut tx, project).await?;
    }
    let action = if input.enabled { "enabled" } else { "disabled" };
    audit(
        &mut tx,
        Some(project),
        Some(actor),
        &format!("mcp.{object}_{action}"),
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Disconnect {
    id: Uuid,
}

async fn disconnect(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Disconnect>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, project, true).await?;
    let removed = sqlx::query("DELETE FROM mcp_grants WHERE project_id=$1 AND id=$2")
        .bind(project)
        .bind(input.id)
        .execute(&mut *tx)
        .await?
        .rows_affected();
    if removed == 0 {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        Some(project),
        Some(actor),
        "mcp.disconnected_by_admin",
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Offline {
    id: Uuid,
    allowed: bool,
}

async fn offline(
    State(app): State<App>,
    headers: HeaderMap,
    Path(project): Path<Uuid>,
    Json(input): Json<Offline>,
) -> Result<StatusCode> {
    let (mut tx, actor, _) = active_admin(&app, &headers, project, true).await?;
    let found =
        sqlx::query("UPDATE mcp_clients SET allow_offline=$3 WHERE project_id=$1 AND id=$2")
            .bind(project)
            .bind(input.id)
            .bind(input.allowed)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if found == 0 {
        return Err(Error::missing());
    }
    if !input.allowed {
        sqlx::query("DELETE FROM mcp_requests WHERE project_id=$1 AND client_id=$2 AND request->>'offline_requested'='true'")
            .bind(project).bind(input.id).execute(&mut *tx).await?;
        sqlx::query(
            "DELETE FROM mcp_grants WHERE project_id=$1 AND client_id=$2 AND offline_approved",
        )
        .bind(project)
        .bind(input.id)
        .execute(&mut *tx)
        .await?;
    }
    let action = if input.allowed {
        "mcp.offline_allowed"
    } else {
        "mcp.offline_disabled"
    };
    audit(
        &mut tx,
        Some(project),
        Some(actor),
        action,
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
