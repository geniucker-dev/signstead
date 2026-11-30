use crate::*;
use axum::extract::{OriginalUri, Path, Query};
use axum::http::Uri;

const PAGE_SIZE: usize = 50;
const EXPORT_LIMIT: usize = 10_000;

// Only public identifiers and fixed object names enter the audit views.
fn safe_target(action: &str, target: &str, project: Option<Uuid>) -> Option<String> {
    if action.starts_with("domain.") {
        return project.map(|id| id.to_string());
    }
    if matches!(action, "mcp.scope_assigned" | "mcp.scope_removed") {
        let (resource, rest) = target.split_once('/')?;
        let subject = rest.rsplit('/').next()?;
        return Some(format!(
            "{}/{}",
            Uuid::parse_str(resource).ok()?,
            Uuid::parse_str(subject).ok()?
        ));
    }
    if action == "recovery.runtime_revoked" && target == "instance" {
        return Some(target.into());
    }
    if action == "kek.rewrapped"
        && let Some((from, to)) = target.split(';').next()?.split_once("->")
        && let (Ok(from), Ok(to)) = (from.parse::<u32>(), to.parse::<u32>())
    {
        return Some(format!("{from}->{to}"));
    }
    if action.starts_with("secret.")
        && let Some((kind, id)) = target.split_once('/')
        && matches!(kind, "website" | "mcp-client" | "mcp-resource")
        && let Ok(id) = Uuid::parse_str(id)
    {
        return Some(format!("{kind}/{id}"));
    }
    if matches!(action, "group.created" | "group.renamed" | "group.deleted") {
        return Uuid::parse_str(target.split('/').next()?)
            .ok()
            .map(|id| id.to_string());
    }
    let ids: Vec<_> = target
        .split('/')
        .map_while(|part| Uuid::parse_str(part).ok())
        .map(|id| id.to_string())
        .collect();
    (!ids.is_empty()).then(|| ids.join("/"))
}

pub(crate) async fn record(
    tx: &mut Tx<'_>,
    project: Option<Uuid>,
    actor: Option<Uuid>,
    action: &str,
    target: &str,
) -> Result<()> {
    insert(tx, (project, project), actor, action, target, None).await
}

pub(crate) async fn record_draft_release(
    tx: &mut Tx<'_>,
    actor: Uuid,
    project: Uuid,
) -> Result<()> {
    insert(
        tx,
        (None, Some(project)),
        Some(actor),
        "domain.draft_released",
        "",
        None,
    )
    .await
}

#[derive(Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ScopeSubject {
    Member,
    Group,
}

#[derive(Serialize)]
pub(crate) struct ScopeChange<'a> {
    pub(crate) resource: Uuid,
    pub(crate) kind: ScopeSubject,
    pub(crate) subject: Uuid,
    pub(crate) scope: &'a str,
}

pub(crate) async fn record_scope_change(
    tx: &mut Tx<'_>,
    project: Uuid,
    actor: Uuid,
    assigned: bool,
    change: ScopeChange<'_>,
) -> Result<()> {
    let action = if assigned {
        "mcp.scope_assigned"
    } else {
        "mcp.scope_removed"
    };
    let target = format!("{}/{}", change.resource, change.subject);
    insert(
        tx,
        (Some(project), Some(project)),
        Some(actor),
        action,
        &target,
        Some(json!(change)),
    )
    .await
}

async fn insert(
    tx: &mut Tx<'_>,
    (project, project_ref): (Option<Uuid>, Option<Uuid>),
    actor: Option<Uuid>,
    action: &str,
    target: &str,
    scope_change: Option<Value>,
) -> Result<()> {
    let result = match action {
        "mcp.consent_denied" | "mcp.refresh_replay_revoked" => "denied",
        _ => "succeeded",
    };
    sqlx::query(
        "INSERT INTO audit_events (id,project_id,project_ref,actor_id,action,target,result,scope_change,correlation_id)
         VALUES (gen_random_uuid(),$1,$2,$3,$4,$5,$6,$7,
           COALESCE(NULLIF(current_setting('signstead.audit_correlation',true),''),
                    set_config('signstead.audit_correlation',gen_random_uuid()::text,true))::uuid)",
    )
    .bind(project)
    .bind(project_ref)
    .bind(actor)
    .bind(action)
    .bind(safe_target(action, target, project_ref).unwrap_or_default())
    .bind(result)
    .bind(scope_change)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

#[derive(Default, Deserialize)]
pub(crate) struct Filters {
    action: Option<String>,
    result: Option<String>,
    correlation: Option<Uuid>,
    from: Option<String>,
    through: Option<String>,
    before: Option<Uuid>,
}

impl Filters {
    async fn validate(&self, tx: &mut Tx<'_>) -> Result<()> {
        let invalid = || Error::bad("invalid_audit_filter");
        if self.action.as_ref().is_some_and(|action| {
            action.len() > 100
                || !action.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._".contains(&byte)
                })
        }) || self
            .result
            .as_deref()
            .is_some_and(|result| !matches!(result, "succeeded" | "denied" | "unknown"))
            || matches!((&self.from,&self.through), (Some(from),Some(through)) if from>through)
        {
            return Err(invalid());
        }
        for date in [&self.from, &self.through].into_iter().flatten() {
            if date.len() != 10
                || !date.bytes().enumerate().all(|(i, byte)| match i {
                    4 | 7 => byte == b'-',
                    _ => byte.is_ascii_digit(),
                })
                || !sqlx::query_scalar::<_, bool>("SELECT pg_input_is_valid($1,'date')")
                    .bind(date)
                    .fetch_one(&mut **tx)
                    .await?
            {
                return Err(invalid());
            }
        }
        Ok(())
    }
}

#[derive(Serialize, sqlx::FromRow)]
struct Event {
    id: Uuid,
    project_id: Option<Uuid>,
    action: String,
    target: Option<String>,
    actor: Option<String>,
    at: String,
    result: Option<String>,
    correlation_id: Option<Uuid>,
    scope_change: Option<Value>,
}

async fn events(
    tx: &mut Tx<'_>,
    project: Option<Uuid>,
    filter: &Filters,
    limit: usize,
) -> Result<Vec<Event>> {
    let mut rows: Vec<Event> = sqlx::query_as(
        "SELECT a.id,a.project_ref AS project_id,a.action,a.target,
          COALESCE(c.email,u.email,a.actor_id::text) AS actor,to_jsonb(a.created_at)#>>'{}' AS at,
          a.result,a.correlation_id,a.scope_change
         FROM audit_events a
         LEFT JOIN console_users c ON c.id=a.actor_id
         LEFT JOIN project_users u ON u.project_id=a.project_id AND u.id=a.actor_id
         WHERE (($1::uuid IS NULL AND a.project_id IS NULL) OR a.project_id=$1)
           AND ($2::text IS NULL OR starts_with(a.action,$2))
           AND ($3::text IS NULL OR COALESCE(a.result,'unknown')=$3)
           AND ($4::uuid IS NULL OR a.correlation_id=$4)
           AND ($5::text IS NULL OR a.created_at>=($5::text::date::timestamp AT TIME ZONE 'UTC'))
           AND ($6::text IS NULL OR a.created_at<(($6::text::date+1)::timestamp AT TIME ZONE 'UTC'))
           AND ($7::uuid IS NULL OR (a.created_at,a.id)<(
             SELECT cursor.created_at,cursor.id FROM audit_events cursor
             WHERE cursor.id=$7 AND cursor.project_id IS NOT DISTINCT FROM $1))
         ORDER BY a.created_at DESC,a.id DESC LIMIT $8",
    )
    .bind(project)
    .bind(filter.action.as_deref())
    .bind(filter.result.as_deref())
    .bind(filter.correlation)
    .bind(filter.from.as_deref())
    .bind(filter.through.as_deref())
    .bind(filter.before)
    .bind(limit as i64)
    .fetch_all(&mut **tx)
    .await?;
    for row in &mut rows {
        row.target = row
            .target
            .as_deref()
            .and_then(|target| safe_target(&row.action, target, row.project_id));
    }
    Ok(rows)
}

pub(crate) async fn recent(tx: &mut Tx<'_>, project: Option<Uuid>) -> Result<Value> {
    Ok(json!(
        events(tx, project, &Filters::default(), PAGE_SIZE).await?
    ))
}

async fn respond(
    app: &App,
    headers: &HeaderMap,
    project: Option<Uuid>,
    uri: &Uri,
    export: bool,
) -> Result<Response> {
    let mut tx = app.0.db.begin().await?;
    if let Some(project) = project {
        let (actor, _) = console::actor(&mut tx, headers, false).await?;
        console::require_project(&mut tx, actor, project).await?;
    } else {
        console::instance_actor(&mut tx, headers, false).await?;
    }
    let Query(filter) =
        Query::<Filters>::try_from_uri(uri).map_err(|_| Error::bad("invalid_audit_filter"))?;
    filter.validate(&mut tx).await?;
    if export && filter.before.is_some() {
        return Err(Error::bad("invalid_audit_filter"));
    }
    let limit = if export { EXPORT_LIMIT } else { PAGE_SIZE };
    let mut rows = events(&mut tx, project, &filter, limit + 1).await?;
    tx.commit().await?;
    if export {
        if rows.len() > limit {
            return Err(Error::bad("audit_export_too_large"));
        }
        let redacted: Vec<_> = rows
            .into_iter()
            .map(|row| {
                json!({
                    "id":row.id,"project_id":row.project_id,"action":row.action,"at":row.at,
                    "result":row.result,"correlation_id":row.correlation_id
                })
            })
            .collect();
        return Ok((
            [(
                header::CONTENT_DISPOSITION,
                "attachment; filename=signstead-audit.json",
            )],
            Json(json!({"events":redacted})),
        )
            .into_response());
    }
    let next = if rows.len() > limit {
        rows.pop();
        rows.last().map(|row| row.id)
    } else {
        None
    };
    Ok(Json(json!({"events":rows,"next":next})).into_response())
}

pub(crate) async fn instance(
    State(app): State<App>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    respond(&app, &headers, None, &uri, false).await
}

pub(crate) async fn instance_export(
    State(app): State<App>,
    headers: HeaderMap,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    respond(&app, &headers, None, &uri, true).await
}

pub(crate) async fn project(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    respond(&app, &headers, Some(id), &uri, false).await
}

pub(crate) async fn project_export(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    OriginalUri(uri): OriginalUri,
) -> Result<Response> {
    respond(&app, &headers, Some(id), &uri, true).await
}
