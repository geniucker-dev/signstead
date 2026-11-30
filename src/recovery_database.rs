use sqlx::postgres::{PgConnectOptions, PgSslMode};
use std::env;

fn required(name: &'static str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| !value.is_empty() && !value.chars().any(char::is_whitespace))
        .ok_or_else(|| format!("{name} is required in --pg-env"))
}

pub(crate) fn options() -> Result<PgConnectOptions, String> {
    for name in [
        "DATABASE_URL",
        "DATABASE_URL_FILE",
        "PGHOSTADDR",
        "PGSERVICE",
        "PGSERVICEFILE",
        "PGPASSWORD",
        "PGOPTIONS",
    ] {
        if env::var_os(name).is_some_and(|value| !value.is_empty()) {
            return Err(format!("{name} conflicts with --pg-env"));
        }
    }
    let host = required("PGHOST")?;
    if host.contains(',')
        || (!host.starts_with('/')
            && host.parse::<std::net::IpAddr>().is_err()
            && !host
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-')))
    {
        return Err("PGHOST must be one host or an absolute Unix socket directory".into());
    }
    let port = required("PGPORT")?
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or("PGPORT must be between 1 and 65535")?;
    let role = required("PGUSER")?;
    let database = required("PGDATABASE")?;
    if database.contains(['=', ',']) || database.contains("://") {
        return Err("PGDATABASE must be one literal database name".into());
    }

    let mut options = PgConnectOptions::new_without_pgpass()
        .host(&host)
        .port(port)
        .username(&role)
        .database(&database);
    if env::var_os("PGSSLMODE").is_some() {
        let mode = required("PGSSLMODE")?
            .parse::<PgSslMode>()
            .map_err(|_| "Invalid PGSSLMODE")?;
        options = options.ssl_mode(mode);
    }
    if let Some(path) = env::var_os("PGPASSFILE") {
        let password = passfile(&path, [&host, &port.to_string(), &database, &role])?;
        options = options.password(&password);
    }
    Ok(options)
}

fn passfile(
    path: &std::ffi::OsStr,
    target: [&str; 4],
) -> Result<zeroize::Zeroizing<String>, String> {
    let error = || "PGPASSFILE must be a readable private file with a matching entry".to_string();
    let file = std::fs::File::open(path).map_err(|_| error())?;
    let metadata = file.metadata().map_err(|_| error())?;
    if !metadata.is_file() || !private_permissions(&metadata) {
        return Err(error());
    }
    let mut contents = zeroize::Zeroizing::new(String::new());
    std::io::Read::read_to_string(&mut &file, &mut contents).map_err(|_| error())?;
    contents
        .lines()
        .find_map(|line| password_entry(line, target))
        .ok_or_else(error)
}

#[cfg(unix)]
fn private_permissions(metadata: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::PermissionsExt;
    metadata.permissions().mode() & 0o077 == 0
}

#[cfg(not(unix))]
fn private_permissions(_: &std::fs::Metadata) -> bool {
    false
}

fn password_entry(line: &str, target: [&str; 4]) -> Option<zeroize::Zeroizing<String>> {
    if line.starts_with('#') {
        return None;
    }
    let mut chars = line.chars();
    for expected in target {
        let mut field = String::new();
        let mut escaped = false;
        loop {
            match chars.next()? {
                ':' => break,
                '\\' => {
                    escaped = true;
                    field.push(chars.next()?);
                }
                c => field.push(c),
            }
        }
        if field != expected && (field != "*" || escaped) {
            return None;
        }
    }
    let mut password = zeroize::Zeroizing::new(String::new());
    while let Some(c) = chars.next() {
        password.push(if c == '\\' { chars.next()? } else { c });
    }
    Some(password)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passfile_uses_target_fields_and_decodes_escapes() {
        let target = ["127.0.0.1", "5432", "restore", "app"];
        assert!(password_entry("127.0.0.1:5432:postgres:admin:dummy", target).is_none());
        assert_eq!(
            password_entry(r"127.0.0.1:5432:restore:app:dummy\:pass\\word", target)
                .as_deref()
                .map(String::as_str),
            Some(r"dummy:pass\word")
        );
        assert!(password_entry(r"\*:5432:restore:app:dummy", target).is_none());
        assert!(password_entry("*:5432:restore:app:dummy", target).is_some());
    }
}
