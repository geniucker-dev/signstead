use crate::*;
use url::Url;

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Website,
    ResourceClient,
}

impl Kind {
    fn table(self) -> &'static str {
        match self {
            Self::Website => "website_redirect_uris",
            Self::ResourceClient => "resource_client_redirect_uris",
        }
    }
}

// Keep the original path and query, including escaping and case, when comparing loopback URIs.
fn loopback(raw: &str) -> Option<(&str, &str)> {
    let remainder = raw.strip_prefix("http://")?;
    let boundary = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let (authority, suffix) = remainder.split_at(boundary);
    let (host, port) = ["127.0.0.1", "[::1]"]
        .into_iter()
        .find_map(|host| authority.strip_prefix(host).map(|port| (host, port)))?;
    if !port.is_empty() {
        let digits = port.strip_prefix(':')?;
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        digits.parse::<u16>().ok().filter(|port| *port > 0)?;
    }
    (!unsafe_characters(raw)).then_some((host, suffix))
}

fn unsafe_characters(raw: &str) -> bool {
    raw.len() > 2048
        || raw.contains(['#', '*', '\\'])
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
}

pub(crate) fn covers(native: bool, registered: &str, requested: &str) -> bool {
    registered == requested
        || (native && loopback(registered).is_some_and(|value| Some(value) == loopback(requested)))
}

fn validate_one(raw: &str, native: bool, reserved: impl Fn(&str) -> bool) -> Result<()> {
    let invalid = || Error::bad("invalid_redirect_uri");
    if unsafe_characters(raw) {
        return Err(invalid());
    }
    let url = Url::parse(raw).map_err(|_| invalid())?;
    let host = url.host_str().ok_or_else(invalid)?;
    if native && url.scheme() == "http" && host == "localhost" {
        return Err(Error::bad("loopback_ip_literal_required"));
    }
    if raw.starts_with("https://") {
        // Check without changing the registered spelling, including an explicit
        // default port, host casing or a URL with an empty path.
        security::navigation_https_url(raw).map_err(|_| invalid())?;
        if reserved(host) {
            return Err(invalid());
        }
    } else if !native || loopback(raw).is_none() {
        return Err(invalid());
    }
    if url.query_pairs().any(|(key, _)| {
        matches!(
            key.as_ref(),
            "code" | "state" | "iss" | "error" | "error_description" | "error_uri"
        )
    }) {
        return Err(invalid());
    }
    Ok(())
}

fn validate(
    app: &App,
    project: &Project,
    uris: &[String],
    native: bool,
    existing: &[String],
) -> Result<()> {
    if !(1..=32).contains(&uris.len()) {
        return Err(Error::bad("invalid_redirect_uris"));
    }
    let mut unique = HashSet::new();
    for uri in uris {
        if !existing.contains(uri) {
            validate_one(uri, native, |host| {
                is_reserved_host(host, &app.0.admin, project.host.as_deref(), &app.0.reserved)
            })?;
        }
        if !unique.insert(uri) {
            return Err(Error::bad("duplicate_redirect_uri"));
        }
    }
    Ok(())
}

fn is_reserved_host(
    host: &str,
    admin: &str,
    project: Option<&str>,
    reserved: &HashSet<String>,
) -> bool {
    let host = host.trim_end_matches('.');
    std::iter::once(admin)
        .chain(project)
        .chain(reserved.iter().map(String::as_str))
        .any(|name| host.eq_ignore_ascii_case(name.trim_end_matches('.')))
}

async fn registered(
    tx: &mut Tx<'_>,
    kind: Kind,
    project: Uuid,
    client: Uuid,
) -> Result<Vec<String>> {
    let query = format!(
        "SELECT uri FROM {} WHERE project_id=$1 AND client_id=$2",
        kind.table()
    );
    Ok(sqlx::query_scalar(&query)
        .bind(project)
        .bind(client)
        .fetch_all(&mut **tx)
        .await?)
}

pub(crate) async fn matches(
    tx: &mut Tx<'_>,
    kind: Kind,
    project: Uuid,
    client: Uuid,
    native: bool,
    requested: &str,
) -> Result<bool> {
    Ok(registered(tx, kind, project, client)
        .await?
        .iter()
        .any(|uri| covers(native, uri, requested)))
}

// Retain existing registrations verbatim when editing a migrated application.
pub(crate) async fn replace(
    tx: &mut Tx<'_>,
    app: &App,
    project: &Project,
    kind: Kind,
    client: Uuid,
    native: bool,
    uris: &[String],
) -> Result<()> {
    let existing = registered(tx, kind, project.id, client).await?;
    validate(app, project, uris, native, &existing)?;
    save(tx, kind, project.id, client, native, uris).await
}

async fn save(
    tx: &mut Tx<'_>,
    kind: Kind,
    project: Uuid,
    client: Uuid,
    native: bool,
    uris: &[String],
) -> Result<()> {
    let table = kind.table();
    let removed = sqlx::query(&format!(
        "DELETE FROM {table} WHERE project_id=$1 AND client_id=$2 AND NOT (uri=ANY($3))"
    ))
    .bind(project)
    .bind(client)
    .bind(uris)
    .execute(&mut **tx)
    .await?
    .rows_affected();
    sqlx::query(&format!(
        "INSERT INTO {table} (project_id,client_id,uri) SELECT $1,$2,unnest($3::text[]) ON CONFLICT DO NOTHING"
    )).bind(project).bind(client).bind(uris).execute(&mut **tx).await?;
    if removed == 0 {
        return Ok(());
    }
    let statements = match kind {
        Kind::Website => [
            ("authorizations", "q.client_id=$2"),
            ("authorization_codes", "q.client_id=$2"),
        ],
        Kind::ResourceClient => [
            ("mcp_requests", "q.client_id=$2"),
            (
                "mcp_codes",
                "EXISTS (SELECT 1 FROM mcp_grants g
                WHERE (g.project_id,g.id)=(q.project_id,q.grant_id) AND g.client_id=$2)",
            ),
        ],
    };
    for (table, owner) in statements {
        let filter = format!("FROM {table} q WHERE q.project_id=$1 AND {owner}");
        let callbacks: Vec<String> = sqlx::query_scalar(&format!(
            "SELECT DISTINCT (request->>'redirect_uri') COLLATE \"C\" {filter}"
        ))
        .bind(project)
        .bind(client)
        .fetch_all(&mut **tx)
        .await?;
        let revoked: Vec<_> = callbacks
            .into_iter()
            .filter(|callback| !uris.iter().any(|uri| covers(native, uri, callback)))
            .collect();
        sqlx::query(&format!(
            "DELETE {filter} AND (request->>'redirect_uri') COLLATE \"C\" = ANY($3)"
        ))
        .bind(project)
        .bind(client)
        .bind(revoked)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_loopback_ports_vary_for_native_clients() {
        for host in ["127.0.0.1", "[::1]"] {
            let uri = format!("http://{host}:8000/cb?x=%2f");
            let actual = format!("http://{host}:9000/cb?x=%2f");
            assert!(validate_one(&uri, true, |_| false).is_ok());
            assert!(covers(true, &uri, &actual));
            assert!(!covers(false, &uri, &actual));
            assert!(!covers(true, &uri, &actual.replace("%2f", "%2F")));
            assert!(!covers(true, &uri, &actual.replace("/cb", "/Cb")));
            assert!(!covers(
                true,
                &uri,
                &actual.replace("9000", "9000@attacker.example")
            ));
        }
        assert!(!covers(
            true,
            "https://example.org/return",
            "https://example.org/Return"
        ));
        assert!(!covers(true, "http://127.0.0.1/cb", "http://[::1]/cb"));
    }

    #[test]
    fn validates_registered_redirects() {
        assert!(matches!(
            validate_one("http://localhost/cb", true, |_| false),
            Err(Error(_, "loopback_ip_literal_required"))
        ));
        for uri in [
            "https://example.org/?%65rror_uri=x",
            "https://example.org/#x",
            "https://@example.org/",
            "https://example.org/*",
            "http://127.1/cb",
            "http://127.0.0.1:0/cb",
            "https://example.org/with space",
        ] {
            assert!(validate_one(uri, true, |_| false).is_err(), "{uri}");
        }
        assert!(validate_one("https://example.org", false, |_| false).is_ok());
        assert!(validate_one("https://example.org", false, |_| true).is_err());
    }

    #[test]
    fn rejects_reserved_dns_hosts_with_a_root_dot() {
        let reserved = HashSet::from(["reserved.example.org".into()]);
        let check = |host: &str| {
            is_reserved_host(
                host,
                "ADMIN.example.org.",
                Some("login.example.org"),
                &reserved,
            )
        };
        for host in [
            "admin.example.org",
            "login.example.org",
            "RESERVED.example.org",
        ] {
            let uri = format!("https://{host}./cb");
            assert!(matches!(
                validate_one(&uri, false, check),
                Err(Error(_, "invalid_redirect_uri"))
            ));
        }
        let external = "https://external.example.org./cb?data=%2f";
        assert!(validate_one(external, false, check).is_ok());
        assert!(covers(false, external, external));
        assert!(!covers(
            false,
            external,
            "https://external.example.org/cb?data=%2f"
        ));
    }
}
