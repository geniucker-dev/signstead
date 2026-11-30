use sqlx::{
    Connection,
    postgres::{PgConnectOptions, PgConnection, PgSslMode},
};
use std::{env, path::Path, time::Duration};
use zeroize::Zeroizing;

struct Target {
    host: String,
    port: u16,
    role: String,
    database: String,
    transport: Transport,
}

enum Transport {
    Socket,
    Tls { ca: String, passfile: String },
}

fn required(name: &'static str) -> Result<String, String> {
    env::var(name)
        .ok()
        .filter(|value| {
            !value.is_empty() && !value.chars().any(|c| c.is_whitespace() || c.is_control())
        })
        .ok_or_else(|| format!("{name} is required in --pg-env"))
}

fn literal_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 63
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
}

fn tcp_host(host: &str) -> bool {
    host.parse::<std::net::IpAddr>().is_ok()
        || crate::security::dns_labels(host)
        || (host.len() <= 63
            && !host.starts_with('-')
            && !host.ends_with('-')
            && host.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
}

impl Target {
    fn read() -> Result<Self, String> {
        for name in ["DATABASE_URL", "DATABASE_URL_FILE"] {
            if env::var_os(name).is_some() {
                return Err(format!("{name} conflicts with --pg-env"));
            }
        }
        for (name, _) in env::vars_os() {
            let name = name.to_string_lossy();
            // libpq and SQLx do not interpret every PG setting the same way.
            if name.starts_with("PG")
                && !name.starts_with("PG_")
                && !matches!(
                    name.as_ref(),
                    "PGHOST"
                        | "PGPORT"
                        | "PGUSER"
                        | "PGDATABASE"
                        | "PGSSLMODE"
                        | "PGPASSFILE"
                        | "PGSSLROOTCERT"
                        | "PGAPPNAME"
                )
            {
                return Err(format!("{name} conflicts with --pg-env"));
            }
        }
        let host = required("PGHOST")?;
        if host.contains(',') || (!host.starts_with('/') && !tcp_host(&host)) {
            return Err("PGHOST must be one host or an absolute Unix socket directory".into());
        }
        let raw_port = required("PGPORT")?;
        let port = raw_port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0 && port.to_string() == raw_port)
            .ok_or("PGPORT must be a decimal port from 1 to 65535 without leading zeros")?;
        let role = required("PGUSER")?;
        if !literal_name(&role) {
            return Err("PGUSER must be one literal role name".into());
        }
        let database = required("PGDATABASE")?;
        if !literal_name(&database)
            || matches!(database.as_str(), "postgres" | "template0" | "template1")
        {
            return Err("PGDATABASE must be one literal recovery database name".into());
        }
        let transport = if host.starts_with('/') {
            if env::var_os("PGSSLMODE").is_some_and(|mode| mode != "disable")
                || env::var_os("PGPASSFILE").is_some()
                || env::var_os("PGSSLROOTCERT").is_some()
            {
                return Err("Unix socket recovery uses peer or local trust, with PGSSLMODE=disable and no password or CA file".into());
            }
            if !Path::new(&host).is_dir() {
                return Err("PGHOST Unix socket directory is unavailable".into());
            }
            Transport::Socket
        } else {
            if env::var("PGSSLMODE").as_deref() != Ok("verify-full") {
                return Err("TCP recovery requires PGSSLMODE=verify-full".into());
            }
            let ca = required("PGSSLROOTCERT")?;
            if ca == "system" || !Path::new(&ca).is_file() || std::fs::File::open(&ca).is_err() {
                return Err("PGSSLROOTCERT must name a readable CA certificate file".into());
            }
            Transport::Tls {
                ca,
                passfile: required("PGPASSFILE")?,
            }
        };
        Ok(Self {
            host,
            port,
            role,
            database,
            transport,
        })
    }

    fn options(&self, database: &str, role: &str) -> Result<PgConnectOptions, String> {
        let mut options = PgConnectOptions::new_without_pgpass()
            .host(&self.host)
            .port(self.port)
            .username(role)
            .database(database);
        match &self.transport {
            Transport::Socket => Ok(options.ssl_mode(PgSslMode::Disable).socket(&self.host)),
            Transport::Tls { ca, passfile: path } => {
                let password = passfile(
                    Path::new(path),
                    [&self.host, &self.port.to_string(), database, role],
                )?;
                options = options
                    .ssl_mode(PgSslMode::VerifyFull)
                    .ssl_root_cert_exclusive(ca)
                    .password(&password);
                Ok(options)
            }
        }
    }
}

pub(crate) fn options() -> Result<PgConnectOptions, String> {
    let target = Target::read()?;
    target.options(&target.database, &target.role)
}

pub(crate) async fn check(maintenance_role: Option<&str>) -> Result<(), String> {
    let target = Target::read()?;
    let app = target.options(&target.database, &target.role)?;
    let options = match maintenance_role {
        Some(role) if literal_name(role) => target.options("postgres", role)?,
        Some(_) => return Err("The maintenance role must be one literal role name".into()),
        None => app,
    };
    tokio::time::timeout(Duration::from_secs(5), PgConnection::connect_with(&options))
        .await
        .map_err(|_| "Recovery database connection timed out")?
        .map_err(|_| "Recovery database connection failed")?;
    Ok(())
}

fn passfile(path: &Path, target: [&str; 4]) -> Result<Zeroizing<String>, String> {
    let error = || {
        "PGPASSFILE must be a readable private file with exact entries for the selected connections"
            .to_string()
    };
    if !path.is_file() {
        return Err(error());
    }
    let file = std::fs::File::open(path).map_err(|_| error())?;
    let metadata = file.metadata().map_err(|_| error())?;
    if !metadata.is_file() || !private_permissions(&metadata) {
        return Err(error());
    }
    let mut contents = Zeroizing::new(String::new());
    std::io::Read::read_to_string(&mut &file, &mut contents).map_err(|_| error())?;
    if contents.contains(['\r', '\0']) {
        return Err(error());
    }
    let mut found = None;
    for line in contents
        .split('\n')
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
    {
        let (fields, password) = password_entry(line).ok_or_else(error)?;
        if fields.iter().any(|field| field.is_empty() || field == "*") || password.is_empty() {
            return Err(error());
        }
        if found.is_none() && fields.iter().map(String::as_str).eq(target) {
            found = Some(password);
        }
    }
    found.ok_or_else(error)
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

fn password_entry(line: &str) -> Option<([String; 4], Zeroizing<String>)> {
    let mut chars = line.chars();
    let mut fields = std::array::from_fn(|_| String::new());
    for field in &mut fields {
        loop {
            match chars.next()? {
                ':' => break,
                '\\' => {
                    let escaped = chars.next()?;
                    if !matches!(escaped, ':' | '\\') {
                        return None;
                    }
                    field.push(escaped);
                }
                c => field.push(c),
            }
        }
    }
    let mut password = Zeroizing::new(String::new());
    while let Some(c) = chars.next() {
        let c = match c {
            '\\' => match chars.next()? {
                c @ (':' | '\\') => c,
                _ => return None,
            },
            ':' => return None,
            c => c,
        };
        password.push(c);
    }
    Some((fields, password))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn passfile_decodes_exact_fields_and_escaped_passwords() {
        let (fields, password) =
            password_entry(r"\:\:1:5432:restore-db:restore-app:dummy\:pass\\word\\").unwrap();
        assert_eq!(fields, ["::1", "5432", "restore-db", "restore-app"]);
        assert_eq!(password.as_str(), "dummy:pass\\word\\");
        assert!(password_entry("db:5432:restore:app:dummy\\").is_none());
        assert!(password_entry("db:5432:restore:app:dummy:password").is_none());
    }
}
