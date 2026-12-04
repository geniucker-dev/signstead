use super::*;

const DOMAIN_LOCK: i64 = 732402179;

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/console/projects/bind", post(create_bound))
        .route(
            "/api/console/projects/{id}/domain/bind",
            post(bind_existing),
        )
        .route("/api/console/projects/{id}/domain/proposal", post(propose))
        .route("/api/console/projects/{id}/domain/reserve", post(reserve))
        .route("/api/console/projects/{id}/domain/release", post(release))
        .route("/api/console/projects/{id}/domain/verify", post(verify))
        .route("/api/console/projects/{id}/domain/pause", post(pause))
        .route("/api/console/projects/{id}/domain/recheck", post(recheck))
        .route("/api/console/projects/{id}/domain/resume", post(resume))
        .route("/api/console/projects/{id}/activate", post(activate))
        .route(
            "/api/console/projects/{id}/draft/cancel",
            post(cancel_draft),
        )
        .route("/api/console/projects/{id}/retire", post(retire))
}

async fn namespace(tx: &mut Tx<'_>) -> Result<()> {
    sqlx::query("SELECT pg_advisory_xact_lock($1)")
        .bind(DOMAIN_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub(crate) async fn invalidate_pending_domain_checks(tx: &mut Tx<'_>) -> Result<u64> {
    // On a stopped instance, release temporary draft holds but keep the
    // candidate and its verification method. Paused issuers stay bound.
    Ok(sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),
          host=CASE WHEN state='draft' THEN NULL ELSE host END,
          domain_expires_at=NULL,domain_txt_digest=NULL,domain_txt_envelope=NULL,
          domain_verified=false,probe=''
         WHERE state IN ('draft','suspended') AND
          (domain_expires_at IS NOT NULL OR domain_txt_digest IS NOT NULL
           OR domain_txt_envelope IS NOT NULL OR probe<>'')",
    )
    .execute(&mut **tx)
    .await?
    .rows_affected())
}

fn candidate(app: &App, raw: Option<&str>) -> Result<Option<String>> {
    let Some(raw) = raw.filter(|v| !v.trim().is_empty()) else {
        return Ok(None);
    };
    let host = binding_host(app, raw)?;
    if !app.0.reserved.contains(&host) && host.len() > 242 {
        return Err(Error::bad("invalid_host"));
    }
    Ok(Some(host))
}

fn binding_host(app: &App, raw: &str) -> Result<String> {
    if raw.trim().is_empty() {
        return Err(Error::bad("domain_host_required"));
    }
    let host = security::host(raw)?;
    if host == app.0.admin {
        return Err(Error::bad("invalid_host"));
    }
    Ok(host)
}

async fn free_expired(tx: &mut Tx<'_>, host: &str) -> Result<()> {
    sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),host=NULL,domain_expires_at=NULL,domain_txt_digest=NULL,domain_txt_envelope=NULL,
        domain_verified=false,probe=''
        WHERE host=$1 AND state='draft' AND domain_expires_at<=clock_timestamp()",
    )
    .bind(host)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Deserialize)]
struct CreateBinding {
    request_id: Uuid,
    name: String,
    host: String,
    first_admin: Option<project_handoff::FirstAdmin>,
}

async fn create_bound(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<CreateBinding>,
) -> Result<Response> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = activation_actor(&mut tx, &headers, input.first_admin.is_some()).await?;
    let name = label(&input.name)?;
    let host = binding_host(&app, &input.host)?;
    let id = input.request_id;
    if id.is_nil() {
        return Err(Error::bad("invalid_request"));
    }
    namespace(&mut tx).await?;
    let version = kek::write_version(&mut tx, &app.0.keys).await?;
    let inserted = sqlx::query(
        "INSERT INTO projects (id,name,candidate_host,probe) VALUES ($1,$2,$3,'')
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(name)
    .bind(&host)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if inserted == 1 {
        free_expired(&mut tx, &host).await?;
        activate_domain(&app, &mut tx, actor, id, version, &host, Binding::Operator).await?;
    } else {
        let project = locked_project(&mut tx, id).await?;
        if project.state != "active"
            || !project.domain_operator_bound
            || project.name != name
            || project.host.as_deref() != Some(&host)
        {
            return Err(Error::conflict("already_exists"));
        }
    }
    activation_response(
        tx,
        id,
        actor,
        input.first_admin,
        inserted == 1,
        StatusCode::OK,
    )
    .await
}

#[derive(Deserialize)]
struct ConfirmBinding {
    host: String,
    revision: Uuid,
    first_admin: Option<project_handoff::FirstAdmin>,
}

async fn bind_existing(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<ConfirmBinding>,
) -> Result<Response> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = activation_actor(&mut tx, &headers, input.first_admin.is_some()).await?;
    let host = binding_host(&app, &input.host)?;
    namespace(&mut tx).await?;
    let version = kek::write_version(&mut tx, &app.0.keys).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state == "active"
        && project.domain_operator_bound
        && project.host.as_deref() == Some(&host)
    {
        return activation_response(
            tx,
            id,
            actor,
            input.first_admin,
            false,
            StatusCode::NO_CONTENT,
        )
        .await;
    }
    let expected = match project.state.as_str() {
        "draft" => &project.candidate_host,
        "suspended" => &project.host,
        _ => return Err(Error::conflict("project_state_changed")),
    };
    if expected.as_deref() != Some(&host) || input.revision != project.domain_revision {
        return Err(Error::conflict("domain_check_changed"));
    }
    if project.domain_external && !project.domain_operator_bound {
        return Err(Error::bad("domain_ownership_required"));
    }
    let activated = project.state == "draft";
    if activated {
        free_expired(&mut tx, &host).await?;
        activate_domain(&app, &mut tx, actor, id, version, &host, Binding::Operator).await?;
    } else {
        resume_domain(&mut tx, actor, id, &host, Binding::Operator).await?;
    }
    activation_response(
        tx,
        id,
        actor,
        input.first_admin,
        activated,
        StatusCode::NO_CONTENT,
    )
    .await
}

#[derive(Deserialize)]
pub(super) struct Draft {
    name: String,
    host: Option<String>,
}

pub async fn create(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Draft>,
) -> Result<Json<Value>> {
    let name = label(&input.name)?;
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let candidate = candidate(&app, input.host.as_deref())?;
    let reserved = candidate
        .as_deref()
        .filter(|host| app.0.reserved.contains(*host));
    let id = Uuid::new_v4();
    if let Some(host) = reserved {
        namespace(&mut tx).await?;
        free_expired(&mut tx, host).await?;
    }
    sqlx::query(
        "INSERT INTO projects
        (id,name,host,candidate_host,domain_verified,domain_expires_at,probe)
        VALUES ($1,$2,$3,$4,$3::text IS NOT NULL,CASE WHEN $3::text IS NOT NULL
        THEN clock_timestamp()+interval '24 hours' END,$5)",
    )
    .bind(id)
    .bind(name)
    .bind(reserved)
    .bind(&candidate)
    .bind(if reserved.is_some() {
        token()
    } else {
        String::new()
    })
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        if reserved.is_some() {
            "domain.reserved_by_operator"
        } else {
            "domain.draft_created"
        },
        candidate.as_deref().unwrap_or(name),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"id":id})))
}

async fn propose(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Draft>,
) -> Result<Response> {
    let name = label(&input.name)?;
    let candidate = candidate(&app, input.host.as_deref())?;
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, false).await?;
    namespace(&mut tx).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state != "draft" {
        return Err(Error::bad("domain_frozen"));
    }
    if project.domain_live && candidate != project.candidate_host {
        return Err(Error::bad("release_domain_first"));
    }
    let revision: Uuid = sqlx::query_scalar(
        "UPDATE projects SET domain_revision=gen_random_uuid(),name=$2,candidate_host=$3,
        domain_external=CASE WHEN candidate_host IS NOT DISTINCT FROM $3 THEN domain_external ELSE false END,
        host=CASE WHEN domain_expires_at>statement_timestamp() THEN host END,
        domain_expires_at=CASE WHEN domain_expires_at>statement_timestamp() THEN domain_expires_at END
        WHERE id=$1 RETURNING domain_revision",
    )
    .bind(id)
    .bind(name)
    .bind(&candidate)
    .fetch_one(&mut *tx)
    .await?;
    // The single UPDATE above releases only expired holds. Clear their proofs
    // so the new candidate cannot inherit a check from the old host.
    sqlx::query("UPDATE projects SET domain_txt_digest=NULL,domain_txt_envelope=NULL,domain_verified=false,probe=''
         WHERE id=$1 AND host IS NULL").bind(id).execute(&mut *tx).await?;
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        "domain.proposed",
        candidate.as_deref().unwrap_or(name),
    )
    .await?;
    tx.commit().await?;
    if headers
        .get("prefer")
        .is_some_and(|value| value == "return=representation")
    {
        Ok(Json(json!({"domain_revision":revision})).into_response())
    } else {
        Ok(StatusCode::NO_CONTENT.into_response())
    }
}

async fn begin_check(
    app: &App,
    tx: &mut Tx<'_>,
    id: Uuid,
    host: &str,
    external: bool,
    version: i32,
) -> Result<Option<String>> {
    let challenge = external.then(|| format!("signstead-v1={}", token()));
    let envelope = challenge
        .as_deref()
        .map(|value| security::seal_domain_txt(app.0.keys.key(version)?, version, id, host, value))
        .transpose()?;
    sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),host=$2,domain_external=$3,domain_verified=NOT $3,
        domain_expires_at=clock_timestamp()+interval '24 hours',domain_txt_digest=$4,probe=$5,domain_txt_envelope=$6,domain_txt_kek_version=$7
        WHERE id=$1",
    )
    .bind(id)
    .bind(host)
    .bind(external)
    .bind(challenge.as_deref().map(digest))
    .bind(if external { String::new() } else { token() })
    .bind(envelope)
    .bind(version)
    .execute(&mut **tx)
    .await?;
    Ok(challenge)
}

#[derive(Deserialize)]
struct AcceptHost {
    host: Option<String>,
    revision: Option<Uuid>,
    operation: Option<Operation>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Operation {
    Start,
    Replace,
}

fn check_version(project: &Project, input: &AcceptHost) -> Result<()> {
    if input.revision != Some(project.domain_revision) {
        return Err(Error::conflict("domain_check_changed"));
    }
    Ok(())
}

fn check_begin(project: &Project, input: &AcceptHost) -> Result<()> {
    check_version(project, input)?;
    let permitted = match input.operation {
        Some(Operation::Start) => !project.domain_live,
        Some(Operation::Replace) => {
            project.domain_live && project.domain_external && !project.domain_verified
        }
        None => false,
    };
    if !permitted {
        return Err(Error::conflict("domain_check_changed"));
    }
    Ok(())
}

async fn reserve(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<AcceptHost>,
) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    namespace(&mut tx).await?;
    let version = kek::write_version(&mut tx, &app.0.keys).await?;
    let project = locked_project(&mut tx, id).await?;
    let expected = input
        .host
        .as_deref()
        .ok_or_else(|| Error::bad("domain_host_required"))?;
    if project.state != "draft" {
        return Err(Error::conflict("project_state_changed"));
    }
    let host = project
        .candidate_host
        .as_deref()
        .filter(|host| *host == expected)
        .ok_or_else(|| Error::conflict("domain_proposal_changed"))?;
    check_begin(&project, &input)?;
    if host == app.0.admin {
        return Err(Error::bad("invalid_host"));
    }
    free_expired(&mut tx, host).await?;
    let external = project.domain_external || !app.0.reserved.contains(host);
    let challenge = begin_check(&app, &mut tx, id, host, external, version).await?;
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        if external {
            "domain.accepted_for_txt_verification"
        } else {
            "domain.reserved_by_operator"
        },
        host,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"host":host,"challenge":challenge})))
}

async fn release(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<AcceptHost>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    namespace(&mut tx).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state != "draft" {
        return Err(Error::bad("domain_frozen"));
    }
    check_version(&project, &input)?;
    let current = project.host.as_deref().or_else(|| {
        project
            .domain_external
            .then_some(project.candidate_host.as_deref())
            .flatten()
    });
    let host = current
        .filter(|host| Some(*host) == input.host.as_deref())
        .ok_or_else(|| Error::conflict("domain_check_changed"))?;
    sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),host=NULL,domain_expires_at=NULL,domain_txt_digest=NULL,domain_txt_envelope=NULL,
        domain_verified=false,domain_external=false,probe='' WHERE id=$1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        "domain.reservation_released",
        host,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

// Called by the scoped project-details route with the project read-locked.
pub(super) async fn dns_record(app: &App, tx: &mut Tx<'_>, id: Uuid) -> Result<Option<Value>> {
    let record: Option<(String,i32,Vec<u8>)> = sqlx::query_as(
        "SELECT host,domain_txt_kek_version,domain_txt_envelope FROM projects WHERE id=$1 AND state IN ('draft','suspended')
         AND domain_external AND NOT domain_verified AND domain_expires_at>clock_timestamp()
         AND domain_txt_envelope IS NOT NULL")
        .bind(id).fetch_optional(&mut **tx).await?;
    record
        .map(|(host, version, envelope)| {
            let value =
                security::open_domain_txt(app.0.keys.key(version)?, version, id, &host, &envelope)?;
            Ok(json!({"name":format!("_signstead.{host}"),"type":"TXT","value":value}))
        })
        .transpose()
}

async fn verify(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    instance_actor(&mut tx, &headers, true).await?;
    let (host, proof): (String, Vec<u8>) = sqlx::query_as(
        "SELECT host,domain_txt_digest FROM projects
        WHERE id=$1 AND state IN ('draft','suspended') AND domain_external AND NOT domain_verified
        AND domain_txt_digest IS NOT NULL AND domain_expires_at>clock_timestamp()",
    )
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?
    .ok_or_else(|| Error::bad("domain_check_expired"))?;
    let resolver = app
        .0
        .domain_dns
        .ok_or_else(|| Error::bad("domain_dns_unconfigured"))?;
    app.limit(Some(id), "domain.txt", &host)?;
    tx.commit().await?;
    if !domain_dns::verify(resolver, &host, &proof).await? {
        return Err(Error::bad("domain_txt_mismatch"));
    }
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let updated = sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),domain_txt_digest=NULL,domain_txt_envelope=NULL,domain_verified=true,probe=$4
        WHERE id=$1 AND host=$2 AND domain_txt_digest=$3 AND state IN ('draft','suspended')
        AND domain_expires_at>clock_timestamp()",
    )
    .bind(id)
    .bind(&host)
    .bind(proof)
    .bind(token())
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated != 1 {
        return Err(Error::bad("domain_check_expired"));
    }
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        "domain.txt_verified",
        &host,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Proof {
    probe: String,
}

#[derive(Deserialize)]
struct Activate {
    probe: String,
    first_admin: Option<project_handoff::FirstAdmin>,
}

fn check_probe<'a>(app: &App, project: &'a Project, proof: &str) -> Result<&'a str> {
    let host = project
        .host
        .as_deref()
        .ok_or_else(|| Error::bad("domain_check_expired"))?;
    if host == app.0.admin {
        return Err(Error::bad("invalid_host"));
    }
    if !project.domain_live {
        return Err(Error::bad("domain_check_expired"));
    }
    if !project.domain_verified || (!project.domain_external && !app.0.reserved.contains(host)) {
        return Err(Error::bad("domain_ownership_required"));
    }
    if project.probe.is_empty()
        || !security::equal(project.probe.as_bytes(), proof.trim().as_bytes())
    {
        return Err(Error::bad("invalid_probe"));
    }
    Ok(host)
}

async fn activate(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Activate>,
) -> Result<Response> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = activation_actor(&mut tx, &headers, input.first_admin.is_some()).await?;
    let version = kek::write_version(&mut tx, &app.0.keys).await?;
    let project = locked_project(&mut tx, id).await?;
    let activated = project.state == "draft";
    if activated {
        let host = check_probe(&app, &project, &input.probe)?;
        activate_domain(&app, &mut tx, actor, id, version, host, Binding::Probe).await?;
    } else if project.state != "active" {
        return Err(Error::bad("domain_frozen"));
    }
    activation_response(
        tx,
        id,
        actor,
        input.first_admin,
        activated,
        StatusCode::NO_CONTENT,
    )
    .await
}

async fn activation_actor(
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    delivers: bool,
) -> Result<(Uuid, String)> {
    if delivers {
        let (user, email, _) = delivery_actor(tx, headers).await?;
        Ok((user, email))
    } else {
        instance_actor(tx, headers, true).await
    }
}

async fn activation_response(
    mut tx: Tx<'_>,
    id: Uuid,
    actor: Uuid,
    first: Option<project_handoff::FirstAdmin>,
    activated: bool,
    empty: StatusCode,
) -> Result<Response> {
    let response = if first.is_some() {
        let project = locked_project(&mut tx, id).await?;
        let link = project_handoff::first_admin(&mut tx, &project, actor, first, activated).await?;
        Json(json!({"id":id,"first_admin_invite":link})).into_response()
    } else if empty == StatusCode::NO_CONTENT {
        empty.into_response()
    } else {
        Json(json!({"id":id})).into_response()
    };
    tx.commit().await?;
    Ok(response)
}

#[derive(Clone, Copy)]
enum Binding {
    Operator,
    Probe,
}

async fn activate_domain(
    app: &App,
    tx: &mut Tx<'_>,
    actor: Uuid,
    id: Uuid,
    version: i32,
    host: &str,
    binding: Binding,
) -> Result<()> {
    let _permit = app.0.key_slots.try_acquire().map_err(|_| Error::busy())?;
    let kid = Uuid::new_v4();
    let (envelope, jwk) = security::signing_key(app.0.keys.key(version)?, version, id, kid).await?;
    sqlx::query("INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk) VALUES ($1,$2,$3,$4,$5)")
        .bind(id)
        .bind(kid)
        .bind(version)
        .bind(envelope)
        .bind(jwk)
        .execute(&mut **tx)
        .await?;
    let operator = matches!(binding, Binding::Operator);
    let updated = sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),state='active',host=$2,
         issuer='https://' || $2,activated_at=clock_timestamp(),domain_expires_at=NULL,
         domain_txt_digest=NULL,domain_txt_envelope=NULL,probe='',
         domain_operator_bound=$3,domain_verified=domain_verified AND NOT $3,
         domain_external=domain_external AND NOT $3
         WHERE id=$1 AND ($3 OR domain_expires_at>clock_timestamp())",
    )
    .bind(id)
    .bind(host)
    .bind(operator)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if updated != 1 {
        return Err(Error::bad("domain_check_expired"));
    }
    audit(
        tx,
        Some(id),
        AuditActor::Instance(actor),
        match binding {
            Binding::Operator => "domain.activated_by_instance_admin",
            Binding::Probe => "domain.activated_after_operator_probe",
        },
        host,
    )
    .await
}

async fn revoke_runtime(tx: &mut Tx<'_>, id: Uuid) -> Result<()> {
    mcp::personal_tokens::revoke_project_tokens(tx, id).await?;
    for statement in [
        "UPDATE invites SET revoked_at=clock_timestamp() WHERE project_id=$1 AND consumed_at IS NULL AND revoked_at IS NULL AND NOT replaced",
        "DELETE FROM mcp_requests WHERE project_id=$1",
        "DELETE FROM mcp_grants WHERE project_id=$1",
        "DELETE FROM oauth_clients WHERE project_id=$1 AND dynamic AND NOT dynamic_approved",
        "DELETE FROM passkey_ceremonies WHERE scope=$1",
        "DELETE FROM project_recoveries WHERE project_id=$1",
        "DELETE FROM project_sessions WHERE project_id=$1",
        "DELETE FROM authorizations WHERE project_id=$1",
    ] {
        sqlx::query(statement).bind(id).execute(&mut **tx).await?;
    }
    Ok(())
}

async fn pause(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state == "suspended" {
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    if project.state != "active" {
        return Err(Error::bad("project_not_active"));
    }
    revoke_runtime(&mut tx, id).await?;
    sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),state='suspended',probe='',domain_expires_at=NULL,
        domain_txt_digest=NULL,domain_txt_envelope=NULL,domain_verified=false,
        domain_external=domain_external AND NOT domain_operator_bound WHERE id=$1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        "domain.paused",
        project.host.as_deref().ok_or_else(Error::internal)?,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn recheck(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<AcceptHost>,
) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let version = kek::write_version(&mut tx, &app.0.keys).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state != "suspended" {
        return Err(Error::bad("domain_not_paused"));
    }
    if project.domain_operator_bound {
        return Err(Error::conflict("domain_check_changed"));
    }
    let host = project.host.as_deref().ok_or_else(Error::internal)?;
    check_begin(&project, &input)?;
    if input.host.as_deref() != Some(host) {
        return Err(Error::conflict("domain_check_changed"));
    }
    if host == app.0.admin {
        return Err(Error::bad("invalid_host"));
    }
    let external = project.domain_external || !app.0.reserved.contains(host);
    if external && host.len() > 242 {
        return Err(Error::bad("invalid_host"));
    }
    let challenge = begin_check(&app, &mut tx, id, host, external, version).await?;
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        "domain.recheck_started",
        host,
    )
    .await?;
    tx.commit().await?;
    Ok(Json(json!({"challenge":challenge})))
}

async fn resume(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Proof>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state == "active" {
        tx.commit().await?;
        return Ok(StatusCode::NO_CONTENT);
    }
    if project.state != "suspended" {
        return Err(Error::bad("domain_not_paused"));
    }
    let host = check_probe(&app, &project, &input.probe)?;
    resume_domain(&mut tx, actor, id, host, Binding::Probe).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn resume_domain(
    tx: &mut Tx<'_>,
    actor: Uuid,
    id: Uuid,
    host: &str,
    binding: Binding,
) -> Result<()> {
    let operator = matches!(binding, Binding::Operator);
    let updated = sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),state='active',domain_expires_at=NULL,domain_txt_digest=NULL,domain_txt_envelope=NULL,probe='',
        domain_operator_bound=$2,domain_verified=domain_verified AND NOT $2,
        domain_external=domain_external AND NOT $2
        WHERE id=$1 AND ($2 OR domain_expires_at>clock_timestamp())",
    )
    .bind(id)
    .bind(operator)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    if updated != 1 {
        return Err(Error::bad("domain_check_expired"));
    }
    sqlx::query("UPDATE signing_keys SET published_at=clock_timestamp() WHERE project_id=$1 AND state='next'")
        .bind(id).execute(&mut **tx).await?;
    audit(
        tx,
        Some(id),
        AuditActor::Instance(actor),
        match binding {
            Binding::Operator => "domain.resumed_by_instance_admin",
            Binding::Probe => "domain.resumed_after_operator_probe",
        },
        host,
    )
    .await
}

async fn cancel_draft(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    namespace(&mut tx).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state != "draft" {
        return Err(Error::conflict("project_state_changed"));
    }
    sqlx::query("UPDATE audit_events SET project_id=NULL WHERE project_id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM projects WHERE id=$1")
        .bind(id)
        .execute(&mut *tx)
        .await?;
    audit_log::record_draft_release(&mut tx, actor, id).await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Retire {
    expected_state: Option<String>,
}

async fn retire(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Retire>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let state = input
        .expected_state
        .as_deref()
        .filter(|state| matches!(*state, "active" | "suspended"))
        .ok_or_else(|| Error::bad("retirement_confirmation_required"))?;
    namespace(&mut tx).await?;
    let project = locked_project(&mut tx, id).await?;
    if project.state != state {
        return Err(Error::conflict("project_state_changed"));
    }
    revoke_runtime(&mut tx, id).await?;
    sqlx::query(
        "UPDATE projects SET domain_revision=gen_random_uuid(),state='retired',probe='',domain_expires_at=NULL,
        domain_txt_digest=NULL,domain_txt_envelope=NULL,
        domain_external=domain_external AND NOT domain_operator_bound,
        domain_verified=domain_verified AND NOT domain_operator_bound
        WHERE id=$1",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?;
    audit(
        &mut tx,
        Some(id),
        AuditActor::Instance(actor),
        "domain.retired",
        project.host.as_deref().ok_or_else(Error::internal)?,
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}
