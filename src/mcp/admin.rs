use super::*;
use crate::console::label;
use axum::Extension;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/project/admin/mcp/access", post(access))
        .route("/api/project/admin/mcp/status", post(status))
        .route("/api/project/admin/mcp/offline", post(offline))
        .route("/api/project/admin/mcp/disconnect", post(disconnect))
}

pub async fn configuration(tx: &mut Tx<'_>, id: Uuid) -> Result<Value> {
    let resources:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',r.id,'name',a.name,'uri',r.uri,'enabled',a.enabled,
        'application_id',a.id,'launch_url',a.launch_url,'revision',a.revision,
        'secret_revision',COALESCE(r.secret_revision,r.id),'previous_secret_expires_at',CASE WHEN r.previous_secret_expires_at>clock_timestamp() THEN r.previous_secret_expires_at END,
        'scopes',COALESCE((SELECT jsonb_agg(jsonb_build_object('scope',s.scope,'description',s.description) ORDER BY s.scope)
          FROM mcp_scopes s WHERE (s.project_id,s.resource_id)= (r.project_id,r.id)),'[]'::jsonb))
        FROM mcp_resources r JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        WHERE r.project_id=$1 ORDER BY a.name,r.id").bind(id).fetch_all(&mut **tx).await?;
    let clients:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('id',c.id,'name',c.name,'resource_id',c.resource_id,
        'secret_revision',CASE WHEN c.secret_digest IS NOT NULL THEN COALESCE(c.secret_revision,c.id) END,'previous_secret_expires_at',CASE WHEN c.previous_secret_expires_at>clock_timestamp() THEN c.previous_secret_expires_at END,
        'enabled',c.enabled,'token_endpoint_auth_method',c.token_auth_method,'client_type',c.client_type,'allow_offline',c.allow_offline,
        'redirect_uri',redirects.uris[1],'redirect_uris',redirects.uris,'scopes',ARRAY(SELECT s.scope FROM mcp_client_scopes s
        WHERE (s.project_id,s.client_id)=(c.project_id,c.id) ORDER BY s.scope))
        FROM mcp_clients c CROSS JOIN LATERAL (SELECT ARRAY(SELECT uri FROM resource_client_redirect_uris
            WHERE project_id=c.project_id AND client_id=c.id ORDER BY uri) AS uris) redirects
        WHERE c.project_id=$1 ORDER BY c.name,c.id").bind(id).fetch_all(&mut **tx).await?;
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
pub(crate) struct ScopeDefinition {
    scope: String,
    description: String,
}

pub(crate) async fn insert_resource(
    tx: &mut Tx<'_>,
    project: Uuid,
    application: Uuid,
    uri: &str,
    scopes: &[ScopeDefinition],
) -> Result<(Uuid, String)> {
    let url = security::mcp_resource_url(uri).map_err(|_| Error::bad("invalid_mcp_uri"))?;
    if url.query().is_some() {
        return Err(Error::bad("invalid_mcp_resource"));
    }
    let id = Uuid::new_v4();
    let secret = token();
    let registered = sqlx::query(
        "INSERT INTO mcp_resources (project_id,id,application_id,uri,secret_digest) VALUES ($1,$2,$3,$4,$5)
        ON CONFLICT (project_id,uri) DO NOTHING",
    ).bind(project).bind(id).bind(application).bind(uri).bind(digest(&secret)).execute(&mut **tx).await?;
    if registered.rows_affected() == 0 {
        return Err(Error::conflict("mcp_resource_already_registered"));
    }
    save_scopes(tx, project, id, scopes).await?;
    Ok((id, secret))
}

pub(crate) async fn save_scopes(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
    input: &[ScopeDefinition],
) -> Result<()> {
    if input.is_empty() || input.len() > 24 {
        return Err(Error::bad("invalid_mcp_resource"));
    }
    let mut definitions = BTreeSet::new();
    for item in input {
        if scopes(&item.scope).as_deref() != Some(std::slice::from_ref(&item.scope))
            || !definitions.insert(item.scope.as_str())
        {
            return Err(Error::bad("invalid_mcp_scope"));
        }
        label(&item.description)?;
    }
    sqlx::query(
        "DELETE FROM mcp_scopes WHERE project_id=$1 AND resource_id=$2 AND NOT (scope=ANY($3))",
    )
    .bind(project)
    .bind(resource)
    .bind(definitions.into_iter().collect::<Vec<_>>())
    .execute(&mut **tx)
    .await?;
    for item in input {
        sqlx::query("INSERT INTO mcp_scopes (project_id,resource_id,scope,description) VALUES ($1,$2,$3,$4)
            ON CONFLICT (project_id,resource_id,scope) DO UPDATE SET description=EXCLUDED.description")
            .bind(project).bind(resource).bind(&item.scope).bind(item.description.trim()).execute(&mut **tx).await?;
    }
    Ok(())
}

pub(crate) async fn validate_client_scopes(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
    scopes: &[String],
) -> Result<()> {
    let found: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM mcp_scopes WHERE project_id=$1 AND resource_id=$2 AND scope=ANY($3)",
    )
    .bind(project)
    .bind(resource)
    .bind(scopes)
    .fetch_one(&mut **tx)
    .await?;
    if found == 0 || found as usize != scopes.len() {
        return Err(Error::bad("invalid_mcp_scope"));
    }
    Ok(())
}

pub(crate) async fn save_client_scopes(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Uuid,
    client: Uuid,
    scopes: &[String],
) -> Result<()> {
    sqlx::query("DELETE FROM mcp_client_scopes WHERE project_id=$1 AND client_id=$2 AND NOT (scope=ANY($3))")
        .bind(project).bind(client).bind(scopes).execute(&mut **tx).await?;
    sqlx::query(
        "INSERT INTO mcp_client_scopes (project_id,client_id,resource_id,scope)
        SELECT $1,$2,$3,unnest($4::text[]) ON CONFLICT DO NOTHING",
    )
    .bind(project)
    .bind(client)
    .bind(resource)
    .bind(scopes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Deserialize)]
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
    Extension(row): Extension<Project>,
    Json(input): Json<Access>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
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
            actor.user,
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

async fn check_application_revision(
    tx: &mut Tx<'_>,
    project: Uuid,
    id: Uuid,
    kind: &Object,
    expected: Option<Uuid>,
) -> Result<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    let actual = sqlx::query_scalar(
        "SELECT a.revision FROM mcp_resources r
        JOIN applications a ON (a.project_id,a.id)=(r.project_id,r.application_id)
        WHERE r.project_id=$1 AND r.id=CASE WHEN $3 THEN $2 ELSE (
            SELECT resource_id FROM mcp_clients WHERE project_id=$1 AND id=$2
        ) END",
    )
    .bind(project)
    .bind(id)
    .bind(matches!(kind, Object::Resource))
    .fetch_optional(&mut **tx)
    .await?
    .ok_or_else(Error::missing)?;
    applications::check_revision(actual, expected)
}

#[derive(Deserialize)]
struct Status {
    kind: Object,
    id: Uuid,
    enabled: bool,
    #[serde(default)]
    revision: Option<Uuid>,
}

async fn status(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Status>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    check_application_revision(&mut tx, project, input.id, &input.kind, input.revision).await?;
    let (statement, object) = match input.kind {
        Object::Resource => (
            "UPDATE applications a SET enabled=$3,revision=gen_random_uuid()
            FROM mcp_resources r WHERE (a.project_id,a.id)=(r.project_id,r.application_id)
            AND r.project_id=$1 AND r.id=$2",
            "resource",
        ),
        Object::Client => (
            "WITH updated AS (
                UPDATE mcp_clients SET enabled=$3 WHERE project_id=$1 AND id=$2
                RETURNING project_id,resource_id
            )
            UPDATE applications a SET revision=gen_random_uuid()
            FROM updated c JOIN mcp_resources r ON (c.project_id,c.resource_id)=(r.project_id,r.id)
            WHERE (a.project_id,a.id)=(r.project_id,r.application_id)",
            "client",
        ),
    };
    let found = sqlx::query(statement)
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
        revoke_runtime(
            &mut tx,
            project,
            input.id,
            matches!(input.kind, Object::Resource),
        )
        .await?;
    }
    let action = if input.enabled { "enabled" } else { "disabled" };
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
        &format!("mcp.{object}_{action}"),
        &input.id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn revoke_runtime(
    tx: &mut Tx<'_>,
    project: Uuid,
    id: Uuid,
    resource: bool,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM mcp_requests r USING mcp_clients c
        WHERE (r.project_id,r.client_id)=(c.project_id,c.id) AND r.project_id=$1
        AND CASE WHEN $3 THEN c.resource_id=$2 ELSE c.id=$2 END",
    )
    .bind(project)
    .bind(id)
    .bind(resource)
    .execute(&mut **tx)
    .await?;
    sqlx::query("DELETE FROM mcp_grants WHERE project_id=$1 AND CASE WHEN $3 THEN resource_id=$2 ELSE client_id=$2 END")
        .bind(project).bind(id).bind(resource).execute(&mut **tx).await?;
    Ok(())
}

#[derive(Deserialize)]
struct Disconnect {
    id: Uuid,
}

async fn disconnect(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Disconnect>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    if !disconnect_grant(&mut tx, project, input.id, None, None).await? {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        Some(project),
        actor.audit(project),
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
    #[serde(default)]
    revision: Option<Uuid>,
}

async fn offline(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Offline>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    check_application_revision(&mut tx, project, input.id, &Object::Client, input.revision).await?;
    let resource =
        sqlx::query_scalar("UPDATE mcp_clients SET allow_offline=$3 WHERE project_id=$1 AND id=$2 RETURNING resource_id")
            .bind(project)
            .bind(input.id)
            .bind(input.allowed)
            .fetch_optional(&mut *tx)
            .await?
            .ok_or_else(Error::missing)?;
    applications::bump_resource_revision(&mut tx, project, resource).await?;
    if !input.allowed {
        revoke_offline(&mut tx, project, input.id).await?;
    }
    let action = if input.allowed {
        "mcp.offline_allowed"
    } else {
        "mcp.offline_disabled"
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

pub(crate) async fn revoke_offline(tx: &mut Tx<'_>, project: Uuid, client: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM mcp_requests WHERE project_id=$1 AND client_id=$2 AND request->>'offline_requested'='true'")
        .bind(project).bind(client).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM mcp_grants WHERE project_id=$1 AND client_id=$2 AND offline_approved")
        .bind(project)
        .bind(client)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
