use super::*;
use axum::extract::FromRequest;
use zeroize::Zeroizing;

#[derive(Deserialize)]
struct Registration {
    token_endpoint_auth_method: Option<String>,
    grant_types: Option<Vec<String>>,
    response_types: Option<Vec<String>>,
    client_name: Option<String>,
    scope: Option<String>,
}

#[derive(Serialize)]
struct RegistrationResponse<'a> {
    client_id: Uuid,
    client_id_issued_at: i64,
    client_name: String,
    redirect_uris: Vec<String>,
    grant_types: Vec<&'static str>,
    response_types: [&'static str; 1],
    token_endpoint_auth_method: String,
    scope: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret_expires_at: Option<u64>,
}

struct Metadata {
    uris: Vec<String>,
    method: String,
    name: String,
    requested: Option<Vec<String>>,
    operations: Vec<String>,
    oidc_scopes: Vec<String>,
    offline_requested: bool,
}

fn metadata(mut body: Value) -> Result<Metadata> {
    let invalid = || Error::bad("invalid_client_metadata");
    let invalid_redirect = || Error::bad("invalid_redirect_uri");
    let fields = body.as_object_mut().ok_or_else(invalid)?;
    let uris: Vec<String> = serde_json::from_value(
        fields
            .remove("redirect_uris")
            .ok_or_else(invalid_redirect)?,
    )
    .map_err(|_| invalid_redirect())?;
    if [
        "token_endpoint_auth_method",
        "grant_types",
        "response_types",
        "client_name",
        "scope",
    ]
    .iter()
    .any(|field| fields.get(*field).is_some_and(Value::is_null))
    {
        return Err(invalid());
    }
    let input: Registration = serde_json::from_value(body).map_err(|_| invalid())?;
    let method = input
        .token_endpoint_auth_method
        .unwrap_or_else(|| "client_secret_basic".into());
    if !matches!(
        method.as_str(),
        "none" | "client_secret_basic" | "client_secret_post"
    ) {
        return Err(invalid());
    }
    if input.grant_types.as_ref().is_some_and(|grants| {
        !grants.iter().any(|grant| grant == "authorization_code")
            || grants
                .iter()
                .any(|grant| !matches!(grant.as_str(), "authorization_code" | "refresh_token"))
    }) || input
        .response_types
        .as_deref()
        .is_some_and(|types| types != ["code"])
    {
        return Err(invalid());
    }
    let name = input
        .client_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .unwrap_or("MCP Client");
    let name = console::label(name).map_err(|_| invalid())?;
    let tokens = match input.scope.as_deref() {
        Some(raw) => scope_tokens(raw)
            .filter(|tokens| tokens.len() <= 28)
            .ok_or_else(invalid)?,
        None => Vec::new(),
    };
    let requested = input.scope.as_ref().map(|_| {
        tokens
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .map(str::to_owned)
            .collect()
    });
    let (offline_requested, oidc_scopes, operations) = partition_scopes(tokens);
    if !oidc_scopes.is_empty() && (oidc_scopes[0] != "openid" || operations.is_empty()) {
        return Err(invalid());
    }
    let operations = if operations.is_empty() {
        Vec::new()
    } else {
        operation_scopes(operations).ok_or_else(invalid)?
    };
    Ok(Metadata {
        uris,
        method,
        name: name.to_owned(),
        requested,
        operations,
        oidc_scopes,
        offline_requested,
    })
}

pub(super) async fn register(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    request: Request,
) -> Result<Response> {
    app.limit(Some(project.id), "oauth.register", "project")?;

    let Json(body) = Json::<Value>::from_request(request, &app)
        .await
        .map_err(|_| Error::bad("invalid_client_metadata"))?;
    let Metadata {
        uris,
        method,
        name,
        requested,
        operations,
        oidc_scopes,
        offline_requested,
    } = metadata(body)?;
    let native = method == "none";
    let client_type = if native {
        "native_public"
    } else {
        "confidential_web"
    };
    redirect_uris::validate(&app, &project, &uris, native, &[])
        .map_err(|_| Error::bad("invalid_redirect_uri"))?;

    let mut check = project::active(&app, &project).await?;
    let available = registration_available(&mut check, project.id).await?;
    check.commit().await?;
    if !available {
        return Err(Error::forbidden());
    }

    let mut tx = project::changing_session(&app, &project).await?;
    if !registration_available(&mut tx, project.id).await? {
        tx.commit().await?;
        return Err(Error::forbidden());
    }
    sqlx::query(
        "DELETE FROM oauth_clients c WHERE c.project_id=$1 AND c.dynamic AND NOT c.dynamic_approved
           AND c.created_at<=clock_timestamp()-interval '1 hour'
           AND NOT EXISTS (
               SELECT FROM mcp_requests q WHERE (q.project_id,q.client_id)=(c.project_id,c.id)
                 AND q.expires_at>clock_timestamp()
           )",
    )
    .bind(project.id)
    .execute(&mut *tx)
    .await?;
    let count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM oauth_clients WHERE project_id=$1 AND dynamic AND NOT dynamic_approved",
    )
    .bind(project.id)
    .fetch_one(&mut *tx)
    .await?;
    if count >= 64 {
        tx.commit().await?;
        return Err(Error::busy());
    }

    let id = Uuid::new_v4();
    let secret = (!native).then(|| Zeroizing::new(token()));
    let secret_revision = secret.as_ref().map(|_| Uuid::new_v4());
    let issued: i64 = sqlx::query_scalar(
        "INSERT INTO oauth_clients
            (project_id,id,name,client_type,token_auth_method,secret_digest,revision,oidc_enabled,dynamic,
             dynamic_requested_scopes,dynamic_allow_offline,secret_revision,secret_kek_version,secret_envelope)
         VALUES ($1,$2,$3,$4,$5,$6,$7,false,true,$8,true,$9,NULL,NULL)
         RETURNING floor(extract(epoch FROM created_at))::bigint",
    )
    .bind(project.id)
    .bind(id)
    .bind(&name)
    .bind(client_type)
    .bind(&method)
    .bind(secret.as_ref().map(|secret| digest(secret.as_str())))
    .bind(Uuid::new_v4())
    .bind(requested.as_deref())
    .bind(secret_revision)
    .fetch_one(&mut *tx)
    .await?;
    redirect_uris::save(&mut tx, project.id, id, native, &uris).await?;
    bind_resources(&mut tx, project.id, Some(id), None, false).await?;
    let (mut effective, offline): (Vec<String>, bool) = sqlx::query_as(
        "SELECT ARRAY(SELECT DISTINCT scope COLLATE \"C\" FROM client_resource_scopes
                       WHERE project_id=$1 AND client_id=$2 ORDER BY 1),
                EXISTS(SELECT FROM client_resource_access WHERE project_id=$1 AND client_id=$2 AND allow_offline)",
    )
    .bind(project.id)
    .bind(id)
    .fetch_one(&mut *tx)
    .await?;
    if effective.is_empty()
        || (offline_requested && !offline)
        || operations
            .iter()
            .any(|scope| effective.binary_search(scope).is_err())
    {
        return Err(Error::bad("invalid_client_metadata"));
    }
    audit(
        &mut tx,
        Some(project.id),
        AuditActor::System,
        "mcp.client_registered",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;

    let mut grants = vec!["authorization_code"];
    effective.extend(oidc_scopes);
    if offline {
        grants.push("refresh_token");
        effective.push("offline_access".into());
    }
    let response = RegistrationResponse {
        client_id: id,
        client_id_issued_at: issued,
        client_name: name,
        redirect_uris: uris,
        grant_types: grants,
        response_types: ["code"],
        token_endpoint_auth_method: method,
        scope: effective.join(" "),
        client_secret: secret.as_ref().map(|secret| secret.as_str()),
        client_secret_expires_at: secret.as_ref().map(|_| 0),
    };
    Ok((
        StatusCode::CREATED,
        oidc::CREDENTIAL_RESPONSE_HEADERS,
        Json(response),
    )
        .into_response())
}

async fn registration_available(tx: &mut Tx<'_>, project: Uuid) -> Result<bool> {
    Ok(sqlx::query_scalar(
        "SELECT EXISTS(SELECT FROM api_resources
                       WHERE project_id=$1 AND enabled AND allow_dynamic_registration)",
    )
    .bind(project)
    .fetch_one(&mut **tx)
    .await?)
}

pub(super) async fn bind_resources(
    tx: &mut Tx<'_>,
    project: Uuid,
    client: Option<Uuid>,
    resource: Option<Uuid>,
    sync_scopes: bool,
) -> Result<()> {
    sqlx::query(
        "WITH pending AS (
            SELECT c.project_id,c.id AS client_id,r.id AS resource_id,c.dynamic_requested_scopes AS requested,
                   r.allow_dynamic_offline AND c.dynamic_allow_offline AS allow_offline
            FROM oauth_clients c JOIN api_resources r USING (project_id)
            WHERE c.project_id=$1 AND c.dynamic AND NOT c.dynamic_approved
              AND r.enabled AND r.allow_dynamic_registration
              AND ($2::uuid IS NULL OR c.id=$2)
              AND ($3::uuid IS NULL OR r.id=$3)
        ), candidates AS (
            SELECT * FROM pending p WHERE p.requested IS NULL
               OR (p.allow_offline AND p.requested=ARRAY['offline_access'])
               OR EXISTS (SELECT FROM mcp_scopes s WHERE (s.project_id,s.resource_id)=(p.project_id,p.resource_id)
                          AND s.scope=ANY(p.requested))
        ), removed AS (
            DELETE FROM client_resource_access a USING pending p
            WHERE (a.project_id,a.client_id,a.resource_id)=(p.project_id,p.client_id,p.resource_id)
              AND NOT EXISTS (SELECT FROM candidates c
                              WHERE (c.project_id,c.client_id,c.resource_id)=(p.project_id,p.client_id,p.resource_id))
        ), inserted AS (
            INSERT INTO client_resource_access (project_id,client_id,resource_id,allow_offline)
            SELECT project_id,client_id,resource_id,allow_offline FROM candidates ON CONFLICT DO NOTHING
            RETURNING project_id,client_id,resource_id
        ), bindings AS (
            SELECT * FROM inserted UNION
            SELECT project_id,client_id,resource_id FROM candidates WHERE $4
        )
        INSERT INTO client_resource_scopes (project_id,client_id,resource_id,scope)
        SELECT b.project_id,b.client_id,b.resource_id,s.scope
        FROM bindings b JOIN mcp_scopes s USING (project_id,resource_id)
        JOIN candidates c USING (project_id,client_id,resource_id)
        WHERE c.requested IS NULL OR c.requested=ARRAY['offline_access'] OR s.scope=ANY(c.requested)
        ON CONFLICT DO NOTHING",
    )
    .bind(project)
    .bind(client)
    .bind(resource)
    .bind(sync_scopes)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_defaults_and_metadata_errors() {
        let uri = "https://client.example.org/callback";
        let defaults = metadata(json!({ "redirect_uris":[uri], "unknown":true })).unwrap();
        assert_eq!(defaults.uris, [uri]);
        assert_eq!(defaults.method, "client_secret_basic");
        assert_eq!(defaults.name, "MCP Client");
        assert_eq!(defaults.requested, None);
        let explicit = metadata(json!({
            "redirect_uris":[uri],"token_endpoint_auth_method":"none","scope":"notes:read"
        }))
        .unwrap();
        assert_eq!(explicit.method, "none");
        assert_eq!(explicit.requested.unwrap(), ["notes:read"]);

        assert!(matches!(
            metadata(json!({"redirect_uris":null})),
            Err(Error(_, "invalid_redirect_uri"))
        ));
        for field in [
            "client_name",
            "response_types",
            "grant_types",
            "token_endpoint_auth_method",
            "scope",
        ] {
            let mut invalid = json!({"redirect_uris":[uri]});
            invalid[field] = Value::Null;
            assert!(matches!(
                metadata(invalid),
                Err(Error(_, "invalid_client_metadata"))
            ));
        }
        for scope in [
            json!(42),
            json!(""),
            json!(" docs:read"),
            json!("docs:read "),
            json!("docs:read\toffline_access"),
            json!("docs:read\noffline_access"),
            json!("docs:read  offline_access"),
        ] {
            assert!(matches!(
                metadata(json!({"redirect_uris":[uri],"scope":scope})),
                Err(Error(_, "invalid_client_metadata"))
            ));
        }
    }

    #[test]
    fn registration_partitions_reserved_scopes() {
        for grants in [
            None,
            Some(vec!["authorization_code"]),
            Some(vec!["authorization_code", "refresh_token"]),
        ] {
            let mut body = json!({
                "redirect_uris":["https://client.example.org/callback"],
                "scope":"email notes:read offline_access openid email"
            });
            if let Some(grants) = grants {
                body["grant_types"] = json!(grants);
            }
            let parsed = metadata(body).unwrap();
            assert!(parsed.offline_requested);
            assert_eq!(parsed.oidc_scopes, ["openid", "email"]);
            assert_eq!(parsed.operations, ["notes:read"]);
            assert_eq!(
                parsed.requested.unwrap(),
                ["email", "notes:read", "offline_access", "openid"]
            );
        }
    }

    #[test]
    fn registration_scope_limits_apply_before_deduplication() {
        let parse = |scope| {
            metadata(json!({
                "redirect_uris":["https://client.example.org/callback"],"scope":scope
            }))
        };
        assert!(parse("a".repeat(64)).is_ok());
        assert!(parse(["read"; 28].join(" ")).is_ok());
        for scope in [
            "a".repeat(65),
            "a".repeat(2049),
            ["read"; 29].join(" "),
            (0..25)
                .map(|i| format!("op:{i}"))
                .collect::<Vec<_>>()
                .join(" "),
        ] {
            assert!(matches!(
                parse(scope),
                Err(Error(_, "invalid_client_metadata"))
            ));
        }
    }
}
