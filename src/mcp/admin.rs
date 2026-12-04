use super::*;
use crate::console::label;
use axum::{Extension, extract::Path};

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/project/admin/resources", get(list).post(create))
        .route(
            "/api/project/admin/resources/{resource}",
            get(detail).patch(update).delete(remove),
        )
        .route(
            "/api/project/admin/resources/{resource}/disconnect",
            post(disconnect_resource),
        )
        .route(
            "/api/project/admin/personal-tokens/revoke",
            post(personal_tokens::admin_revoke),
        )
        .route("/api/project/admin/mcp/access", post(access))
        .route("/api/project/admin/mcp/offline", post(offline))
        .route("/api/project/admin/mcp/disconnect", post(disconnect))
}

pub(crate) async fn configuration(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Option<Uuid>,
) -> Result<Value> {
    let mut resources:Vec<Value>=sqlx::query_scalar(&format!("SELECT jsonb_build_object('id',r.id,'name',r.name,'uri',r.uri,'enabled',r.enabled,
        'revision',r.revision,'launch_url',r.launch_url,'allow_personal_tokens',r.allow_personal_tokens,
        'access_token_format',r.access_token_format,'jwt_include_email',r.jwt_include_email,
        'allow_dynamic_registration',r.allow_dynamic_registration,'allow_dynamic_offline',r.allow_dynamic_offline,
        'secret_revision',r.secret_revision,'secret_retrievable',r.secret_envelope IS NOT NULL,'previous_secret_expires_at',CASE WHEN r.previous_secret_expires_at>clock_timestamp() THEN r.previous_secret_expires_at END,
        'personal_tokens',COALESCE((SELECT jsonb_agg(jsonb_build_object(
            'id',t.id,'name',t.name,'user_id',t.user_id,'email',u.email,'scopes',t.scopes,
            'created_at',t.created_at,'expires_at',t.expires_at,'last_used_at',t.last_used_at
          ) ORDER BY t.created_at DESC,t.id)
          FROM mcp_personal_tokens t JOIN project_users u ON (u.project_id,u.id)=(t.project_id,t.user_id)
          WHERE (t.project_id,t.resource_id)=(r.project_id,r.id) AND {}),'[]'::jsonb),
        'scopes',COALESCE((SELECT jsonb_agg(jsonb_build_object('scope',s.scope,'description',s.description) ORDER BY s.scope)
          FROM mcp_scopes s WHERE (s.project_id,s.resource_id)=(r.project_id,r.id)),'[]'::jsonb))
        FROM api_resources r WHERE r.project_id=$1 AND ($2::uuid IS NULL OR r.id=$2)
        ORDER BY lower(r.name),r.id",personal_tokens::live_predicate())).bind(project).bind(resource).fetch_all(&mut **tx).await?;
    let clients = associations(tx, project, resource, None).await?;
    let sources:Vec<Value>=sqlx::query_scalar("SELECT jsonb_build_object('resource_id',resource_id,'scope',scope,
        'kind','member','subject',user_id) FROM mcp_user_scopes WHERE project_id=$1 AND ($2::uuid IS NULL OR resource_id=$2)
        UNION ALL SELECT jsonb_build_object('resource_id',resource_id,'scope',scope,'kind','group','subject',group_id)
        FROM mcp_group_scopes WHERE project_id=$1 AND ($2::uuid IS NULL OR resource_id=$2)
        ORDER BY 1").bind(project).bind(resource).fetch_all(&mut **tx).await?;
    let connections = connections(tx, project, resource, None).await?;
    for (field, entries) in [
        ("clients", &clients),
        ("sources", &sources),
        ("connections", &connections),
    ] {
        let indexed = project_admin::group_by_id(entries, "resource_id");
        for resource in &mut resources {
            let id = resource["id"].as_str().unwrap_or_default();
            let associated = indexed.get(id).map_or(&[][..], Vec::as_slice);
            resource[field] = json!(associated);
        }
    }
    Ok(json!({"resources":resources,"clients":clients,"sources":sources,"connections":connections}))
}

pub(crate) async fn associations(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Option<Uuid>,
    client: Option<Uuid>,
) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar("SELECT jsonb_build_object('id',c.id,'name',c.name,
        'resource_id',r.id,'resource_name',r.name,'resource_uri',r.uri,
        'secret_revision',c.secret_revision,'secret_retrievable',c.secret_envelope IS NOT NULL,
        'previous_secret_expires_at',CASE WHEN c.previous_secret_expires_at>clock_timestamp() THEN c.previous_secret_expires_at END,
        'enabled',c.enabled,'dynamic',c.dynamic,'token_endpoint_auth_method',c.token_auth_method,'client_type',c.client_type,'allow_offline',a.allow_offline,
        'redirect_uri',redirects.uris[1],'redirect_uris',redirects.uris,'scopes',ARRAY(SELECT s.scope FROM client_resource_scopes s
        WHERE (s.project_id,s.client_id,s.resource_id)=(a.project_id,a.client_id,a.resource_id) ORDER BY s.scope))
        FROM client_resource_access a
        JOIN oauth_clients c ON (c.project_id,c.id)=(a.project_id,a.client_id)
        JOIN api_resources r ON (r.project_id,r.id)=(a.project_id,a.resource_id)
        CROSS JOIN LATERAL (SELECT ARRAY(SELECT uri FROM client_redirect_uris
            WHERE project_id=c.project_id AND client_id=c.id ORDER BY uri) AS uris) redirects
        WHERE a.project_id=$1 AND (NOT c.dynamic OR c.dynamic_approved)
          AND ($2::uuid IS NULL OR a.resource_id=$2) AND ($3::uuid IS NULL OR a.client_id=$3)
        ORDER BY lower(r.name),lower(c.name),r.id,c.id")
        .bind(project).bind(resource).bind(client).fetch_all(&mut **tx).await?)
}

pub(crate) async fn connections(
    tx: &mut Tx<'_>,
    project: Uuid,
    resource: Option<Uuid>,
    client: Option<Uuid>,
) -> Result<Vec<Value>> {
    Ok(sqlx::query_scalar(
        "SELECT jsonb_build_object('kind','resource','id',g.id,'client_id',g.client_id,'resource_id',g.resource_id,
        'resource',r.name,'member',u.email,'user_id',u.id,'client',c.name,'scopes',g.scopes,'offline_until',f.expires_at)
        FROM mcp_grants g JOIN project_users u ON (u.project_id,u.id)=(g.project_id,g.user_id)
        JOIN oauth_clients c ON (c.project_id,c.id)=(g.project_id,g.client_id)
        JOIN api_resources r ON (r.project_id,r.id)=(g.project_id,g.resource_id)
        LEFT JOIN mcp_refresh_families f ON (f.project_id,f.grant_id)=(g.project_id,g.id)
            AND f.expires_at>clock_timestamp()
        WHERE g.project_id=$1 AND ($2::uuid IS NULL OR g.resource_id=$2)
          AND ($3::uuid IS NULL OR g.client_id=$3) ORDER BY u.email,c.name,g.id",
    )
    .bind(project)
    .bind(resource)
    .bind(client)
    .fetch_all(&mut **tx)
    .await?)
}

async fn read(app: &App, headers: &HeaderMap, row: &Project, id: Option<Uuid>) -> Result<Value> {
    let (mut tx, _) = project_admin::read(app, headers, row).await?;
    let mut mcp = configuration(&mut tx, row.id, id).await?;
    tx.commit().await?;
    Ok(mcp["resources"].take())
}

async fn list(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
) -> Result<Json<Value>> {
    Ok(Json(
        json!({"resources":read(&app,&headers,&row,None).await?}),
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
        .as_array_mut()
        .into_iter()
        .flatten()
        .next()
        .map(|value| Json(value.take()))
        .ok_or_else(Error::missing)
}

#[derive(Deserialize)]
struct Create {
    name: String,
    uri: String,
    scopes: Vec<ScopeDefinition>,
    launch_url: Option<String>,
    #[serde(default = "applications::enabled")]
    enabled: bool,
    access_token_format: Option<String>,
    #[serde(default)]
    jwt_include_email: bool,
    #[serde(default)]
    allow_personal_tokens: bool,
    #[serde(default)]
    allow_dynamic_registration: bool,
    #[serde(default)]
    allow_dynamic_offline: bool,
}

async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Create>,
) -> Result<Json<Value>> {
    let format = input.access_token_format.as_deref().unwrap_or("opaque");
    let (mut tx, actor, version) = if format == "opaque" {
        let (tx, actor, version) = project_admin::write_with_kek(&app, &headers, &row).await?;
        (tx, actor, Some(version))
    } else {
        let (tx, actor) = project_admin::write(&app, &headers, &row).await?;
        (tx, actor, None)
    };
    if !matches!(format, "opaque" | "jwt")
        || (format != "jwt" && input.jwt_include_email)
        || (input.allow_dynamic_offline && !input.allow_dynamic_registration)
    {
        return Err(Error::bad("invalid_mcp_resource"));
    }
    if version.is_some() {
        actor.require_delivery(&headers)?;
    }
    let url = security::mcp_resource_url(&input.uri).map_err(|_| Error::bad("invalid_mcp_uri"))?;
    if url.query().is_some() {
        return Err(Error::bad("invalid_mcp_resource"));
    }
    let id = Uuid::new_v4();
    let revision = Uuid::new_v4();
    let secret = version
        .map(|version| {
            security::SealedSecret::generate(
                app.0.keys.key(version)?,
                version,
                security::SecretPurpose::ApiResource,
                row.id,
                id,
            )
        })
        .transpose()?;
    let secret_revision = secret.as_ref().map(|secret| secret.revision);
    let registered = sqlx::query(
        "INSERT INTO api_resources (project_id,id,uri,name,enabled,revision,secret_digest,launch_url,
            access_token_format,jwt_include_email,allow_dynamic_registration,allow_dynamic_offline,secret_revision,secret_kek_version,secret_envelope,allow_personal_tokens)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) ON CONFLICT (project_id,uri) DO NOTHING",
    )
    .bind(row.id)
    .bind(id)
    .bind(&input.uri)
    .bind(label(&input.name)?)
    .bind(input.enabled)
    .bind(revision)
    .bind(secret.as_ref().map(|secret| secret.digest.as_slice()))
    .bind(applications::launch_url(input.launch_url.as_deref())?)
    .bind(format)
    .bind(input.jwt_include_email)
    .bind(input.allow_dynamic_registration)
    .bind(input.allow_dynamic_offline)
    .bind(secret_revision)
    .bind(version)
    .bind(secret.as_ref().map(|secret| secret.envelope.as_slice()))
    .bind(input.allow_personal_tokens)
    .execute(&mut *tx)
    .await?;
    if registered.rows_affected() == 0 {
        return Err(Error::conflict("mcp_resource_already_registered"));
    }
    save_scopes(&mut tx, row.id, id, &input.scopes).await?;
    if input.allow_dynamic_registration {
        registration::bind_resources(&mut tx, row.id, None, Some(id), false).await?;
    }
    audit(
        &mut tx,
        Some(row.id),
        actor.audit(row.id),
        "mcp.resource_created",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    let mut response = json!({"id":id,"revision":revision,"kind":"mcp-resource",
        "secret_revision":secret_revision,"secret_retrievable":secret_revision.is_some()});
    if secret_revision.is_some() {
        response["credential_id"] = json!(id);
    }
    Ok(Json(response))
}

async fn check_revision(tx: &mut Tx<'_>, project: Uuid, id: Uuid, expected: Uuid) -> Result<()> {
    let actual =
        sqlx::query_scalar("SELECT revision FROM api_resources WHERE project_id=$1 AND id=$2")
            .bind(project)
            .bind(id)
            .fetch_optional(&mut **tx)
            .await?
            .ok_or_else(Error::missing)?;
    applications::check_revision(actual, expected)
}

#[derive(Deserialize)]
struct Update {
    revision: Uuid,
    name: Option<String>,
    enabled: Option<bool>,
    scopes: Option<Vec<ScopeDefinition>>,
    jwt_include_email: Option<bool>,
    allow_personal_tokens: Option<bool>,
    allow_dynamic_registration: Option<bool>,
    allow_dynamic_offline: Option<bool>,
    #[serde(default, deserialize_with = "applications::nullable_string")]
    launch_url: Option<Option<String>>,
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
    check_revision(&mut tx, project, id, input.revision).await?;
    let (before, format, before_email, before_registration, before_offline, before_pat): (bool, String, bool, bool, bool, bool) =
        sqlx::query_as("SELECT enabled,access_token_format,jwt_include_email,allow_dynamic_registration,allow_dynamic_offline,allow_personal_tokens
            FROM api_resources WHERE project_id=$1 AND id=$2")
            .bind(project).bind(id).fetch_one(&mut *tx).await?;
    let revision = Uuid::new_v4();
    let enabled = input.enabled.unwrap_or(before);
    let email = input.jwt_include_email.unwrap_or(before_email);
    let allow_pat = input.allow_personal_tokens.unwrap_or(before_pat);
    let registration = input
        .allow_dynamic_registration
        .unwrap_or(before_registration);
    let offline = registration && input.allow_dynamic_offline.unwrap_or(before_offline);
    if (email && format != "jwt") || (!registration && input.allow_dynamic_offline == Some(true)) {
        return Err(Error::bad("invalid_mcp_resource"));
    }
    let url = input
        .launch_url
        .as_ref()
        .map(|url| applications::launch_url(url.as_deref()))
        .transpose()?
        .flatten();
    sqlx::query(
        "UPDATE api_resources SET name=COALESCE($3,name),enabled=$4,revision=$5,
        launch_url=CASE WHEN $6 THEN $7 ELSE launch_url END,
        jwt_include_email=$8,allow_dynamic_registration=$9,allow_dynamic_offline=$10,allow_personal_tokens=$11
        WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(id)
    .bind(input.name.as_deref().map(label).transpose()?)
    .bind(enabled)
    .bind(revision)
    .bind(input.launch_url.is_some())
    .bind(url)
    .bind(email)
    .bind(registration)
    .bind(offline)
    .bind(allow_pat)
    .execute(&mut *tx)
    .await?;
    if let Some(scopes) = &input.scopes {
        save_scopes(&mut tx, project, id, scopes).await?;
        invalidate_narrowed_requests(&mut tx, project, id, None).await?;
        narrow(&mut tx, project, NarrowTarget::Resource(id)).await?;
    }
    if before_offline && !offline {
        let changed: Vec<Uuid> = sqlx::query_scalar(
            "UPDATE client_resource_access a SET allow_offline=false FROM oauth_clients c
             WHERE (c.project_id,c.id)=(a.project_id,a.client_id)
               AND a.project_id=$1 AND a.resource_id=$2 AND c.dynamic AND a.allow_offline
             RETURNING a.client_id",
        )
        .bind(project)
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("UPDATE oauth_clients SET revision=gen_random_uuid() WHERE project_id=$1 AND id=ANY($2) AND dynamic_approved")
            .bind(project).bind(&changed).execute(&mut *tx).await?;
        for client in changed {
            revoke_offline(&mut tx, project, client, id).await?;
        }
    } else if offline && !before_offline {
        sqlx::query(
            "UPDATE client_resource_access a SET allow_offline=true FROM oauth_clients c
             WHERE (c.project_id,c.id)=(a.project_id,a.client_id)
               AND a.project_id=$1 AND a.resource_id=$2 AND c.dynamic AND NOT c.dynamic_approved
               AND c.dynamic_allow_offline
               AND NOT a.allow_offline",
        )
        .bind(project)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    if enabled && registration {
        registration::bind_resources(
            &mut tx,
            project,
            None,
            Some(id),
            !before_registration || input.scopes.is_some(),
        )
        .await?;
    } else if (!enabled && before) || (!registration && before_registration) {
        sqlx::query(
            "DELETE FROM client_resource_access a USING oauth_clients c
             WHERE (c.project_id,c.id)=(a.project_id,a.client_id)
               AND a.project_id=$1 AND a.resource_id=$2 AND c.dynamic AND NOT c.dynamic_approved",
        )
        .bind(project)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    }
    // Existing consent did not cover disclosing an email address.
    if !enabled || (email && !before_email) {
        revoke_runtime(&mut tx, project, id, true).await?;
    }
    if (before && !enabled) || (before_pat && !allow_pat) || email != before_email {
        personal_tokens::revoke_resource_tokens(&mut tx, project, id).await?;
    }
    if before == enabled
        || input.name.is_some()
        || input.scopes.is_some()
        || input.launch_url.is_some()
        || email != before_email
        || allow_pat != before_pat
        || registration != before_registration
        || offline != before_offline
    {
        audit(
            &mut tx,
            Some(project),
            actor.audit(project),
            "mcp.resource_updated",
            &id.to_string(),
        )
        .await?;
    }
    if before != enabled {
        let action = if enabled {
            "mcp.resource_enabled"
        } else {
            "mcp.resource_disabled"
        };
        audit(
            &mut tx,
            Some(project),
            actor.audit(project),
            action,
            &id.to_string(),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(Json(json!({"id":id,"revision":revision})))
}

async fn remove(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(id): Path<Uuid>,
    Json(input): Json<applications::Revision>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    check_revision(&mut tx, row.id, id, input.revision).await?;
    sqlx::query(
        "UPDATE oauth_clients SET revision=gen_random_uuid()
         WHERE project_id=$1 AND id IN (
             SELECT client_id FROM client_resource_access WHERE project_id=$1 AND resource_id=$2
         )",
    )
    .bind(row.id)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    personal_tokens::revoke_resource_tokens(&mut tx, row.id, id).await?;
    sqlx::query("DELETE FROM api_resources WHERE project_id=$1 AND id=$2")
        .bind(row.id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        Some(row.id),
        actor.audit(row.id),
        "mcp.resource_deleted",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub(crate) struct ScopeDefinition {
    scope: String,
    description: String,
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
    let definitions: Vec<_> = definitions.into_iter().collect();
    sqlx::query(
        "UPDATE oauth_clients SET revision=gen_random_uuid()
         WHERE project_id=$1 AND id IN (
             SELECT client_id FROM client_resource_scopes
             WHERE project_id=$1 AND resource_id=$2 AND NOT (scope=ANY($3))
         )",
    )
    .bind(project)
    .bind(resource)
    .bind(&definitions)
    .execute(&mut **tx)
    .await?;
    sqlx::query(
        "DELETE FROM mcp_scopes WHERE project_id=$1 AND resource_id=$2 AND NOT (scope=ANY($3))",
    )
    .bind(project)
    .bind(resource)
    .bind(definitions)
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
    sqlx::query("DELETE FROM client_resource_scopes WHERE project_id=$1 AND client_id=$2 AND resource_id=$3 AND NOT (scope=ANY($4))")
        .bind(project).bind(client).bind(resource).bind(scopes).execute(&mut **tx).await?;
    sqlx::query(
        "INSERT INTO client_resource_scopes (project_id,client_id,resource_id,scope)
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

fn present<'de, D, T>(d: D) -> std::result::Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    T::deserialize(d).map(Some)
}

#[derive(Deserialize)]
struct AccessWire {
    resource: Uuid,
    kind: Kind,
    subject: Uuid,
    #[serde(default, deserialize_with = "present")]
    scope: Option<String>,
    #[serde(default, deserialize_with = "present")]
    allow: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    scopes: Option<Vec<String>>,
}

struct Access {
    resource: Uuid,
    kind: Kind,
    subject: Uuid,
    change: AccessChange,
}

impl<'de> Deserialize<'de> for Access {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        struct ObjectOnly;

        impl<'de> serde::de::Visitor<'de> for ObjectOnly {
            type Value = Access;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                let wire =
                    AccessWire::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Access::try_from(wire).map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_map(ObjectOnly)
    }
}

enum AccessChange {
    Single { scope: String, allow: bool },
    Replace(BTreeSet<String>),
}

impl TryFrom<AccessWire> for Access {
    type Error = &'static str;

    fn try_from(input: AccessWire) -> std::result::Result<Self, Self::Error> {
        let change = match (input.scope, input.allow, input.scopes) {
            (Some(scope), Some(allow), None) => AccessChange::Single { scope, allow },
            (None, None, Some(scopes)) => AccessChange::Replace(scopes.into_iter().collect()),
            _ => return Err("expected scope and allow, or scopes"),
        };
        Ok(Self {
            resource: input.resource,
            kind: input.kind,
            subject: input.subject,
            change,
        })
    }
}

async fn access(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Json(input): Json<Access>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(&app, &headers, &row).await?;
    let project = row.id;
    let (table, column, directory) = match input.kind {
        Kind::Member => ("mcp_user_scopes", "user_id", "project_users"),
        Kind::Group => ("mcp_group_scopes", "group_id", "project_groups"),
    };
    sqlx::query_scalar::<_, Uuid>(
        "SELECT id FROM api_resources WHERE project_id=$1 AND id=$2 FOR KEY SHARE",
    )
    .bind(project)
    .bind(input.resource)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;
    sqlx::query_scalar::<_, Uuid>(&format!(
        "SELECT id FROM {directory} WHERE project_id=$1 AND id=$2 FOR KEY SHARE"
    ))
    .bind(project)
    .bind(input.subject)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(Error::missing)?;

    let requested: Vec<_> = match &input.change {
        AccessChange::Single { scope, .. } => vec![scope.as_str()],
        AccessChange::Replace(scopes) => scopes.iter().map(String::as_str).collect(),
    };
    if !requested.is_empty() {
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM mcp_scopes WHERE project_id=$1 AND resource_id=$2 AND scope=ANY($3)",
        )
        .bind(project)
        .bind(input.resource)
        .bind(&requested)
        .fetch_one(&mut *tx)
        .await?;
        if count as usize != requested.len() {
            return Err(Error::missing());
        }
    }

    let old: BTreeSet<String> = sqlx::query_scalar(&format!(
        "SELECT scope FROM {table} WHERE project_id=$1 AND resource_id=$2 AND {column}=$3"
    ))
    .bind(project)
    .bind(input.resource)
    .bind(input.subject)
    .fetch_all(&mut *tx)
    .await?
    .into_iter()
    .collect();
    let desired = match input.change {
        AccessChange::Replace(scopes) => scopes,
        AccessChange::Single { scope, allow } => {
            let mut desired = old.clone();
            if allow {
                desired.insert(scope);
            } else {
                desired.remove(&scope);
            }
            desired
        }
    };
    let removed: Vec<_> = old.difference(&desired).cloned().collect();
    let added: Vec<_> = desired.difference(&old).cloned().collect();

    let members = if removed.is_empty() {
        Vec::new()
    } else {
        match input.kind {
            Kind::Member => vec![input.subject],
            Kind::Group => project_groups::members(&mut tx, project, input.subject).await?,
        }
    };
    if !removed.is_empty() {
        sqlx::query(&format!(
            "DELETE FROM {table}
             WHERE project_id=$1 AND resource_id=$2 AND {column}=$3 AND scope=ANY($4)"
        ))
        .bind(project)
        .bind(input.resource)
        .bind(input.subject)
        .bind(&removed)
        .execute(&mut *tx)
        .await?;
    }
    if !added.is_empty() {
        sqlx::query(&format!(
            "INSERT INTO {table} (project_id,resource_id,{column},scope)
             SELECT $1,$2,$3,unnest($4::text[])"
        ))
        .bind(project)
        .bind(input.resource)
        .bind(input.subject)
        .bind(&added)
        .execute(&mut *tx)
        .await?;
    }
    if !removed.is_empty() {
        narrow(
            &mut tx,
            project,
            NarrowTarget::Users {
                ids: &members,
                resource: Some(input.resource),
            },
        )
        .await?;
    }
    for (assigned, scope) in removed
        .iter()
        .map(|scope| (false, scope))
        .chain(added.iter().map(|scope| (true, scope)))
    {
        audit_log::record_scope_change(
            &mut tx,
            project,
            actor.user,
            assigned,
            audit_log::ScopeChange {
                resource: input.resource,
                kind: match input.kind {
                    Kind::Member => audit_log::ScopeSubject::Member,
                    Kind::Group => audit_log::ScopeSubject::Group,
                },
                subject: input.subject,
                scope,
            },
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn revoke_runtime(
    tx: &mut Tx<'_>,
    project: Uuid,
    id: Uuid,
    resource: bool,
) -> Result<()> {
    for table in ["mcp_requests", "mcp_grants"] {
        sqlx::query(&format!("DELETE FROM {table} WHERE project_id=$1 AND CASE WHEN $3 THEN resource_id=$2 ELSE client_id=$2 END"))
            .bind(project).bind(id).bind(resource).execute(&mut **tx).await?;
    }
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
    disconnect_connection(&app, &headers, &row, input.id, None).await
}

async fn disconnect_resource(
    State(app): State<App>,
    headers: HeaderMap,
    Extension(row): Extension<Project>,
    Path(resource): Path<Uuid>,
    Json(input): Json<Disconnect>,
) -> Result<StatusCode> {
    disconnect_connection(&app, &headers, &row, input.id, Some(resource)).await
}

async fn disconnect_connection(
    app: &App,
    headers: &HeaderMap,
    row: &Project,
    grant: Uuid,
    resource: Option<Uuid>,
) -> Result<StatusCode> {
    let (mut tx, actor) = project_admin::write(app, headers, row).await?;
    if !disconnect_grant(&mut tx, row.id, grant, resource, None, None).await? {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        Some(row.id),
        actor.audit(row.id),
        "mcp.disconnected_by_admin",
        &grant.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Offline {
    id: Uuid,
    resource_id: Option<Uuid>,
    allowed: bool,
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
    let bindings: Vec<(Uuid, bool, Uuid)> = sqlx::query_as(
        "SELECT a.resource_id,a.allow_offline,c.revision FROM client_resource_access a
         JOIN oauth_clients c ON (c.project_id,c.id)=(a.project_id,a.client_id)
         WHERE a.project_id=$1 AND a.client_id=$2 AND ($3::uuid IS NULL OR a.resource_id=$3)
           AND (NOT c.dynamic OR c.dynamic_approved)
         LIMIT 2",
    )
    .bind(project)
    .bind(input.id)
    .bind(input.resource_id)
    .fetch_all(&mut *tx)
    .await?;
    let (resource, allowed, revision) = match bindings.as_slice() {
        [] => return Err(Error::missing()),
        [binding] => *binding,
        _ => return Err(Error::bad("invalid_application")),
    };
    if let Some(expected) = input.revision {
        applications::check_revision(revision, expected)?;
    }
    if allowed != input.allowed {
        sqlx::query(
            "UPDATE client_resource_access SET allow_offline=$4
            WHERE (project_id,client_id,resource_id)=($1,$2,$3)",
        )
        .bind(project)
        .bind(input.id)
        .bind(resource)
        .bind(input.allowed)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "UPDATE oauth_clients SET revision=gen_random_uuid() WHERE project_id=$1 AND id=$2",
        )
        .bind(project)
        .bind(input.id)
        .execute(&mut *tx)
        .await?;
        record_offline_change(
            &mut tx,
            project,
            input.id,
            resource,
            input.allowed,
            actor.audit(project),
        )
        .await?;
    }
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) async fn record_offline_change(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    resource: Uuid,
    allowed: bool,
    actor: AuditActor,
) -> Result<()> {
    let action = if allowed {
        "mcp.offline_allowed"
    } else {
        revoke_offline(tx, project, client, resource).await?;
        "mcp.offline_disabled"
    };
    audit(
        tx,
        Some(project),
        actor,
        action,
        &format!("{client}/{resource}"),
    )
    .await
}

async fn revoke_offline(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Uuid,
    resource: Uuid,
) -> Result<()> {
    sqlx::query(
        "DELETE FROM mcp_requests WHERE (project_id,client_id,resource_id)=($1,$2,$3)
        AND request->>'offline_requested'='true'",
    )
    .bind(project)
    .bind(client)
    .bind(resource)
    .execute(&mut **tx)
    .await?;
    sqlx::query("UPDATE mcp_grants SET offline_approved=false WHERE (project_id,client_id,resource_id)=($1,$2,$3)")
        .bind(project).bind(client).bind(resource).execute(&mut **tx).await?;
    sqlx::query(
        "DELETE FROM mcp_refresh_families f USING mcp_grants g
        WHERE (f.project_id,f.grant_id)=(g.project_id,g.id)
          AND (g.project_id,g.client_id,g.resource_id)=($1,$2,$3)",
    )
    .bind(project)
    .bind(client)
    .bind(resource)
    .execute(&mut **tx)
    .await?;
    Ok(())
}
