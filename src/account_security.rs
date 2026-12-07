use super::*;

impl Scope {
    fn session_table(&self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Console => ("console_sessions", "$2::uuid IS NULL", "12 hours"),
            Self::Project(_) => ("project_sessions", "project_id=$2", "7 days"),
        }
    }

    pub(super) fn cookie_name(&self) -> &'static str {
        match self {
            Self::Console => console::COOKIE,
            Self::Project(_) => project::COOKIE,
        }
    }
}

pub(super) async fn sessions(
    scope: &Scope,
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    user: Uuid,
) -> Result<Vec<Value>> {
    let (table, filter, idle) = scope.session_table();
    Ok(sqlx::query_scalar(&format!(
        "SELECT jsonb_build_object('id',id,'current',digest=$3,'last_seen',last_seen,'expires_at',expires_at)
         FROM {table} WHERE user_id=$1 AND {filter}
         AND expires_at>clock_timestamp() AND last_seen>clock_timestamp()-interval '{idle}'
         ORDER BY (digest=$3) DESC,last_seen DESC,id"
    ))
    .bind(user)
    .bind(scope.project())
    .bind(scope.session_digest(headers))
    .fetch_all(&mut **tx)
    .await?)
}

#[derive(Deserialize)]
pub(super) struct SessionContext {
    account_id: Uuid,
    current_session_id: Uuid,
}

impl SessionContext {
    pub(super) async fn actor(
        &self,
        scope: &Scope,
        tx: &mut Tx<'_>,
        headers: &HeaderMap,
        recent: bool,
    ) -> Result<(Uuid, String)> {
        let actor = match scope.actor(tx, headers, recent).await {
            Err(error) if error.1 == "recent_login_required" => {
                let (user, _) = scope.actor(tx, headers, false).await?;
                self.check(scope, tx, headers, user).await?;
                return Err(error);
            }
            result => result?,
        };
        self.check(scope, tx, headers, actor.0).await?;
        Ok(actor)
    }

    pub(super) async fn check(
        &self,
        scope: &Scope,
        tx: &mut Tx<'_>,
        headers: &HeaderMap,
        user: Uuid,
    ) -> Result<()> {
        check_account(user, self.account_id)?;
        check_session(scope, tx, headers, user, self.current_session_id).await
    }
}

pub(super) async fn check_session(
    scope: &Scope,
    tx: &mut Tx<'_>,
    headers: &HeaderMap,
    user: Uuid,
    expected: Uuid,
) -> Result<()> {
    let (table, filter, _) = scope.session_table();
    let id: Uuid = sqlx::query_scalar(&format!(
        "SELECT id FROM {table} WHERE user_id=$1 AND {filter} AND digest=$3"
    ))
    .bind(user)
    .bind(scope.project())
    .bind(scope.session_digest(headers))
    .fetch_one(&mut **tx)
    .await?;
    if id != expected {
        return Err(Error::conflict("security_session_changed"));
    }
    Ok(())
}

#[derive(Deserialize)]
pub(super) struct RevokeSession {
    #[serde(flatten)]
    context: SessionContext,
    id: Uuid,
}

pub(super) async fn revoke_session(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<RevokeSession>,
) -> Result<Response> {
    let scope = Scope::from(scope);
    let mut tx = scope.lock(&app).await?;
    let (user, _) = input
        .context
        .actor(&scope, &mut tx, &headers, false)
        .await?;
    let (table, filter, _) = scope.session_table();
    let removed: Option<Vec<u8>> = sqlx::query_scalar(&format!(
        "DELETE FROM {table} WHERE user_id=$1 AND {filter} AND id=$3 RETURNING digest"
    ))
    .bind(user)
    .bind(scope.project())
    .bind(input.id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(proof) = removed {
        sqlx::query("DELETE FROM passkey_ceremonies WHERE scope=$1 AND session_digest=$2")
            .bind(scope.id())
            .bind(proof)
            .execute(&mut *tx)
            .await?;
        audit(
            &mut tx,
            scope.project(),
            scope.audit_actor(user),
            "account.session_revoked",
            &input.id.to_string(),
        )
        .await?;
    }
    tx.commit().await?;
    if input.id == input.context.current_session_id {
        return Ok(security::signed_out(scope.cookie_name()));
    }
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Deserialize)]
pub(super) struct NewPassword {
    #[serde(flatten)]
    context: SessionContext,
    password: String,
}

pub(super) async fn change_password(
    State(app): State<App>,
    scope: Option<Extension<Project>>,
    headers: HeaderMap,
    Json(input): Json<NewPassword>,
) -> Result<Response> {
    let scope = Scope::from(scope);
    let mut tx = scope.lock(&app).await?;
    let (user, _) = input.context.actor(&scope, &mut tx, &headers, true).await?;
    app.limit(
        scope.project(),
        "account.change_password",
        &user.to_string(),
    )?;
    let previous: String = match scope.project() {
        Some(project) => {
            sqlx::query_scalar(
                "SELECT password_hash FROM project_users WHERE project_id=$1 AND id=$2",
            )
            .bind(project)
            .bind(user)
            .fetch_one(&mut *tx)
            .await?
        }
        None => {
            sqlx::query_scalar("SELECT password_hash FROM console_users WHERE id=$1")
                .bind(user)
                .fetch_one(&mut *tx)
                .await?
        }
    };
    tx.commit().await?;
    if password(&app, input.password.clone(), Some(previous)).await? {
        return Err(Error::bad("password_unchanged"));
    }
    let hash = new_password(&app, input.password).await?;

    // Recheck the same account and session under the normal authentication lock.
    // A login, logout or competing password change may have happened while hashing.
    let mut tx = scope.lock(&app).await?;
    let (user, _) = input.context.actor(&scope, &mut tx, &headers, true).await?;
    match scope.project() {
        Some(project) => {
            for statement in [
                "DELETE FROM project_recoveries WHERE project_id=$1 AND user_id=$2",
                "DELETE FROM authorizations WHERE project_id=$1 AND member_id=$2",
            ] {
                sqlx::query(statement)
                    .bind(project)
                    .bind(user)
                    .execute(&mut *tx)
                    .await?;
            }
            sqlx::query("UPDATE project_users SET password_hash=$3 WHERE project_id=$1 AND id=$2")
                .bind(project)
                .bind(user)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
            project_recovery::invalidate_sessions(&mut tx, project, user).await?;
            invalidate(&mut tx, Some(project), user, false).await?;
        }
        None => {
            sqlx::query("DELETE FROM console_recoveries WHERE user_id=$1")
                .bind(user)
                .execute(&mut *tx)
                .await?;
            sqlx::query("UPDATE console_users SET password_hash=$2 WHERE id=$1")
                .bind(user)
                .bind(hash)
                .execute(&mut *tx)
                .await?;
            console::invalidate_sessions(&mut tx, user).await?;
        }
    }
    audit(
        &mut tx,
        scope.project(),
        scope.audit_actor(user),
        "account.password_changed",
        &user.to_string(),
    )
    .await?;
    tx.commit().await?;
    Ok(security::signed_out(scope.cookie_name()))
}
