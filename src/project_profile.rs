use crate::*;
use axum::Extension;

#[derive(Serialize, sqlx::FromRow)]
pub(crate) struct Profile {
    pub(crate) display_name: String,
    pub(crate) username: String,
    revision: Uuid,
}

pub(crate) async fn read(tx: &mut Tx<'_>, project: Uuid, user: Uuid) -> Result<Profile> {
    Ok(sqlx::query_as(
        "SELECT COALESCE(display_name,'member-' || id::text) AS display_name,
         COALESCE(username,'member-' || id::text) AS username, profile_revision AS revision
         FROM project_users WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(user)
    .fetch_one(&mut **tx)
    .await?)
}

#[derive(Deserialize)]
pub(crate) struct Update {
    account_id: Uuid,
    revision: Uuid,
    display_name: String,
    username: String,
}

pub(crate) async fn update(
    State(app): State<App>,
    Extension(project): Extension<Project>,
    headers: HeaderMap,
    Json(input): Json<Update>,
) -> Result<Json<Profile>> {
    let mut tx = project::changing_session(&app, &project).await?;
    let (user, _) = project::session(&mut tx, &headers, project.id)
        .await?
        .ok_or_else(Error::unauthorized)?;
    if user != input.account_id {
        return Err(Error::conflict("profile_account_changed"));
    }
    let previous = read(&mut tx, project.id, user).await?;
    if previous.revision != input.revision {
        return Err(Error::conflict("profile_changed"));
    }
    let name = input.display_name.trim();
    if name.is_empty() || name.chars().count() > 100 || name.chars().any(char::is_control) {
        return Err(Error::bad("invalid_profile_name"));
    }
    let username = input.username.trim().to_ascii_lowercase();
    let alphanumeric = |byte: &u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    if !(3..=48).contains(&username.len())
        || !username.as_bytes().first().is_some_and(alphanumeric)
        || !username.as_bytes().last().is_some_and(alphanumeric)
        || !username
            .bytes()
            .all(|byte| alphanumeric(&byte) || b"._-".contains(&byte))
    {
        return Err(Error::bad("invalid_profile_username"));
    }
    let own_default = format!("member-{user}");
    if username != own_default
        && username
            .strip_prefix("member-")
            .is_some_and(|suffix| Uuid::parse_str(suffix).is_ok_and(|id| id.to_string() == suffix))
    {
        return Err(Error::bad("profile_username_reserved"));
    }
    if name != previous.display_name || username != previous.username {
        sqlx::query(
            "UPDATE project_users SET display_name=$3,username=$4,profile_revision=$5
             WHERE project_id=$1 AND id=$2",
        )
        .bind(project.id)
        .bind(user)
        .bind((name != own_default).then_some(name))
        .bind((username != own_default).then_some(username))
        .bind(Uuid::new_v4())
        .execute(&mut *tx)
        .await
        .map_err(|error| {
            if error.as_database_error().and_then(|db| db.constraint())
                == Some("project_users_username")
            {
                Error::conflict("profile_username_taken")
            } else {
                error.into()
            }
        })?;
        audit(
            &mut tx,
            Some(project.id),
            Some(user),
            "account.profile_updated",
            &user.to_string(),
        )
        .await?;
    }
    let profile = read(&mut tx, project.id, user).await?;
    tx.commit().await?;
    Ok(Json(profile))
}
