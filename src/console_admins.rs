use super::*;

const AUTHORITY_LOCK: i64 = 732402178;

// All console authorization uses shared mode. Role, invitation and recovery
// transitions take exclusive mode before locking sessions or changing authority.
pub async fn authority_lock(tx: &mut Tx<'_>, exclusive: bool) -> Result<()> {
    let statement = if exclusive {
        "SELECT pg_advisory_xact_lock($1)"
    } else {
        "SELECT pg_advisory_xact_lock_shared($1)"
    };
    sqlx::query(statement)
        .bind(AUTHORITY_LOCK)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

pub fn router() -> Router<App> {
    Router::new()
        .route("/api/console/administrators", get(list))
        .route("/api/console/administrators/invite", post(invite))
        .route(
            "/api/console/administrators/invites/{id}/revoke",
            post(revoke_invite),
        )
        .route("/api/console/administrators/{id}/access", post(change))
        .route("/api/console/admin-invite", post(preview))
        .route("/api/console/admin-invite/accept", post(accept))
        .route("/api/console/recovery", post(reset))
        .route("/api/console/recovery/preview", post(recovery_preview))
}

async fn list(State(app): State<App>, headers: HeaderMap) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    instance_actor(&mut tx, &headers, false).await?;
    let users = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',u.id,'email',u.email,'disabled',u.disabled_at IS NOT NULL) FROM console_users u ORDER BY u.email",
    )
    .fetch_all(&mut *tx)
    .await?;
    let invites = sqlx::query_scalar::<_, Value>(
        "SELECT jsonb_build_object('id',i.id,'email',i.email,'expires_at',i.expires_at) FROM console_invites i
         WHERE consumed_at IS NULL AND revoked_at IS NULL AND expires_at>clock_timestamp()
         ORDER BY expires_at DESC",
    )
    .fetch_all(&mut *tx)
    .await?;
    let events = audit_log::recent(&mut tx, None).await?;
    tx.commit().await?;
    Ok(Json(
        json!({"users":users,"invites":invites,"events":events}),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Invite {
    email: String,
}

async fn invite(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Invite>,
) -> Result<Json<Value>> {
    let email = security::email(&input.email)?;
    let mut tx = app.0.db.begin().await?;
    let (actor, _, _) = delivery_actor(&mut tx, &headers).await?;
    let disabled: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM console_users WHERE email=$1 AND disabled_at IS NOT NULL)",
    )
    .bind(&email)
    .fetch_one(&mut *tx)
    .await?;
    if disabled {
        return Err(Error::bad("administrator_disabled"));
    }
    let id = Uuid::new_v4();
    let secret = token();
    sqlx::query("INSERT INTO console_invites (digest,id,email,issuer_id) VALUES ($1,$2,$3,$4)")
        .bind(digest(&secret))
        .bind(id)
        .bind(&email)
        .bind(actor)
        .execute(&mut *tx)
        .await?;
    audit(
        &mut tx,
        None,
        AuditActor::Instance(actor),
        "console.invite_created",
        &format!("{id}/{email}"),
    )
    .await?;
    tx.commit().await?;
    Ok(Json(
        json!({"url":format!("https://{}/console/invite#token={secret}",app.0.admin)}),
    ))
}

#[derive(Deserialize)]
struct Link {
    token: String,
}

#[derive(sqlx::FromRow)]
struct Pending {
    id: Uuid,
    email: String,
}

async fn pending(tx: &mut Tx<'_>, proof: &[u8]) -> Result<Pending> {
    sqlx::query_as(
        "SELECT i.id,i.email FROM console_invites i JOIN console_users u ON u.id=i.issuer_id
        WHERE i.digest=$1 AND i.consumed_at IS NULL AND i.revoked_at IS NULL
        AND i.expires_at>clock_timestamp() AND u.disabled_at IS NULL
        AND NOT EXISTS(SELECT 1 FROM console_users target WHERE target.email=i.email AND target.disabled_at IS NOT NULL)",
    ).bind(proof).fetch_optional(&mut **tx).await?.ok_or_else(|| Error::bad("invalid_admin_invite"))
}

async fn preview(State(app): State<App>, Json(input): Json<Link>) -> Result<Json<Value>> {
    let mut tx = app.0.db.begin().await?;
    authority_lock(&mut tx, false).await?;
    let invite = pending(&mut tx, &digest(&input.token)).await?;
    let existing: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM console_users WHERE email=$1)")
            .bind(&invite.email)
            .fetch_one(&mut *tx)
            .await?;
    tx.commit().await?;
    Ok(Json(json!({"email":invite.email,"existing":existing})))
}

#[derive(Deserialize)]
struct Accept {
    token: String,
    password: Option<String>,
    current_session_id: Option<Uuid>,
}

async fn accept(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Accept>,
) -> Result<Response> {
    let proof = digest(&input.token);
    let password = if let Some(password) = input.password {
        // Reject invalid or existing-account links before expensive password hashing.
        let mut tx = app.0.db.begin().await?;
        authority_lock(&mut tx, false).await?;
        let invite = pending(&mut tx, &proof).await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM console_users WHERE email=$1)")
                .bind(invite.email)
                .fetch_one(&mut *tx)
                .await?;
        tx.commit().await?;
        if exists {
            return Err(Error::bad("admin_sign_in_to_accept"));
        }
        Some(new_password(&app, password).await?)
    } else {
        None
    };
    let mut tx = app.0.db.begin().await?;
    authority_lock(&mut tx, true).await?;
    let invite = pending(&mut tx, &proof).await?;
    let existing: Option<Uuid> = sqlx::query_scalar("SELECT id FROM console_users WHERE email=$1")
        .bind(&invite.email)
        .fetch_optional(&mut *tx)
        .await?;
    let id = if let Some(expected) = existing {
        let (id, _, session) = actor_session(&mut tx, &headers, false).await?;
        if input
            .current_session_id
            .is_some_and(|expected| expected != session)
        {
            return Err(Error::conflict("security_session_changed"));
        }
        if id != expected {
            return Err(Error::bad("admin_invite_wrong_account"));
        }
        actor_session(&mut tx, &headers, true).await?;
        id
    } else {
        let id = Uuid::new_v4();
        let password = password.ok_or_else(|| Error::bad("invalid_password"))?;
        sqlx::query("INSERT INTO console_users (id,email,password_hash) VALUES ($1,$2,$3)")
            .bind(id)
            .bind(&invite.email)
            .bind(password)
            .execute(&mut *tx)
            .await?;
        id
    };
    let consumed = sqlx::query(
        "UPDATE console_invites SET consumed_at=clock_timestamp()
        WHERE id=$1 AND expires_at>clock_timestamp()",
    )
    .bind(invite.id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if consumed != 1 {
        return Err(Error::bad("invalid_admin_invite"));
    }
    audit(
        &mut tx,
        None,
        AuditActor::Instance(id),
        "console.invite_accepted",
        &format!("{}/{}", invite.id, id),
    )
    .await?;
    if existing.is_some() {
        // Acceptance checked recent authentication but did not verify a password.
        // Keep the current session's proof and absolute expiration.
        tx.commit().await?;
        Ok(StatusCode::NO_CONTENT.into_response())
    } else {
        issue_session(tx, &headers, id).await
    }
}

async fn revoke_invite(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    authority_lock(&mut tx, true).await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let changed = sqlx::query(
        "UPDATE console_invites SET revoked_at=clock_timestamp()
        WHERE id=$1 AND consumed_at IS NULL AND revoked_at IS NULL",
    )
    .bind(id)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if changed != 1 {
        return Err(Error::missing());
    }
    audit(
        &mut tx,
        None,
        AuditActor::Instance(actor),
        "console.invite_revoked",
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Change {
    operation: Operation,
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Disable,
    Enable,
}

async fn invalidate_invites(tx: &mut Tx<'_>, target: Uuid) -> Result<()> {
    sqlx::query(
        "UPDATE console_invites i SET revoked_at=clock_timestamp()
        FROM console_users u WHERE u.id=$1 AND i.consumed_at IS NULL AND i.revoked_at IS NULL
        AND (i.email=u.email OR i.issuer_id=u.id)",
    )
    .bind(target)
    .execute(&mut **tx)
    .await?;
    Ok(())
}

pub(crate) async fn invalidate_sessions(tx: &mut Tx<'_>, target: Uuid) -> Result<()> {
    sqlx::query("DELETE FROM console_sessions WHERE user_id=$1")
        .bind(target)
        .execute(&mut **tx)
        .await?;
    passkeys::invalidate(tx, None, target, false).await?;
    Ok(())
}

async fn change(
    State(app): State<App>,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(input): Json<Change>,
) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    authority_lock(&mut tx, true).await?;
    let (actor, _) = instance_actor(&mut tx, &headers, true).await?;
    let disabled = matches!(input.operation, Operation::Disable);
    let updated = sqlx::query(
        "UPDATE console_users SET disabled_at=CASE WHEN $2 THEN clock_timestamp() END WHERE id=$1",
    )
    .bind(id)
    .bind(disabled)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    if updated == 0 {
        return Err(Error::missing());
    }
    if disabled {
        let still_has_admin: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM console_users WHERE disabled_at IS NULL)",
        )
        .fetch_one(&mut *tx)
        .await?;
        if !still_has_admin {
            return Err(Error::conflict("last_instance_admin"));
        }
        invalidate_invites(&mut tx, id).await?;
        project_handoff::revoke_instance_links(&mut tx, id).await?;
        sqlx::query("DELETE FROM console_recoveries WHERE user_id=$1")
            .bind(id)
            .execute(&mut *tx)
            .await?;
        invalidate_sessions(&mut tx, id).await?;
    }
    let action = if disabled {
        "console.disabled"
    } else {
        "console.enabled"
    };
    audit(
        &mut tx,
        None,
        AuditActor::Instance(actor),
        action,
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

pub async fn issue_recovery(db: &PgPool, email: &str, revoke_passkeys: bool) -> Result<String> {
    let mut tx = db.begin().await?;
    authority_lock(&mut tx, true).await?;
    let id: Uuid = sqlx::query_scalar("SELECT id FROM console_users WHERE email=$1")
        .bind(security::email(email)?)
        .fetch_optional(&mut *tx)
        .await?
        .ok_or_else(Error::missing)?;
    let secret = token();
    let revoke_passkeys:bool=sqlx::query_scalar("INSERT INTO console_recoveries (user_id,digest,expires_at,revoke_passkeys)
        VALUES ($1,$2,clock_timestamp()+interval '30 minutes',$3)
        ON CONFLICT (user_id) DO UPDATE SET digest=excluded.digest,expires_at=excluded.expires_at,
        revoke_passkeys=excluded.revoke_passkeys OR (console_recoveries.revoke_passkeys AND console_recoveries.expires_at>clock_timestamp())
        RETURNING revoke_passkeys").bind(id).bind(digest(&secret)).bind(revoke_passkeys).fetch_one(&mut *tx).await?;
    invalidate_sessions(&mut tx, id).await?;
    invalidate_invites(&mut tx, id).await?;
    if revoke_passkeys {
        passkeys::invalidate(&mut tx, None, id, true).await?;
        project_handoff::revoke_instance_links(&mut tx, id).await?;
    }
    audit(
        &mut tx,
        None,
        AuditActor::System,
        if revoke_passkeys {
            "console.compromise_recovery_issued_by_operator"
        } else {
            "console.recovery_issued_by_operator"
        },
        &id.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(secret)
}

async fn recovery_preview(State(app): State<App>, Json(input): Json<Link>) -> Result<Json<Value>> {
    let (email, revoke_passkeys): (String,bool) = sqlx::query_as(
        "SELECT u.email,r.revoke_passkeys FROM console_recoveries r JOIN console_users u ON u.id=r.user_id
         WHERE r.digest=$1 AND r.expires_at>clock_timestamp()",
    )
    .bind(digest(&input.token))
    .fetch_optional(&app.0.db)
    .await?
    .ok_or_else(|| Error::bad("invalid_admin_recovery"))?;
    Ok(Json(
        json!({"email":email,"revoke_passkeys":revoke_passkeys}),
    ))
}

#[derive(Deserialize)]
struct Reset {
    token: String,
    password: String,
}

async fn reset(
    State(app): State<App>,
    headers: HeaderMap,
    Json(input): Json<Reset>,
) -> Result<Response> {
    let proof = digest(&input.token);
    let invalid = || Error::bad("invalid_admin_recovery");
    let exists: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM console_recoveries
        WHERE digest=$1 AND expires_at>clock_timestamp())",
    )
    .bind(&proof)
    .fetch_one(&app.0.db)
    .await?;
    if !exists {
        return Err(invalid());
    }
    let password = new_password(&app, input.password).await?;
    let mut tx = app.0.db.begin().await?;
    authority_lock(&mut tx, true).await?;
    let (id,revoke_passkeys): (Uuid,bool) = sqlx::query_as("DELETE FROM console_recoveries WHERE digest=$1 AND expires_at>clock_timestamp() RETURNING user_id,revoke_passkeys")
        .bind(proof).fetch_optional(&mut *tx).await?.ok_or_else(invalid)?;
    let updated =
        sqlx::query("UPDATE console_users SET password_hash=$2,disabled_at=NULL WHERE id=$1")
            .bind(id)
            .bind(password)
            .execute(&mut *tx)
            .await?
            .rows_affected();
    if updated != 1 {
        return Err(invalid());
    }
    invalidate_sessions(&mut tx, id).await?;
    if revoke_passkeys {
        passkeys::invalidate(&mut tx, None, id, true).await?;
        project_handoff::revoke_instance_links(&mut tx, id).await?;
    }
    invalidate_invites(&mut tx, id).await?;
    audit(
        &mut tx,
        None,
        AuditActor::Instance(id),
        if revoke_passkeys {
            "console.compromise_recovery_completed"
        } else {
            "console.recovery_completed"
        },
        &id.to_string(),
    )
    .await?;
    issue_session(tx, &headers, id).await
}
