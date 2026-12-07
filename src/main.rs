#[cfg(test)]
mod application_tests;
mod applications;
mod audit_log;
mod console;
mod domain_dns;
mod kek;
mod mcp;
mod member_management;
mod oidc;
mod passkeys;
mod project;
mod project_admin;
mod project_groups;
mod project_handoff;
mod project_profile;
mod project_recovery;
mod recovery_database;
mod redirect_uris;
mod runtime_recovery;
mod secret_rotation;
mod security;
mod signing_keys;
mod website_access;

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::get,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction, postgres::PgPoolOptions};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    io::IsTerminal,
    net::Ipv4Addr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use uuid::Uuid;

type Result<T> = std::result::Result<T, Error>;
type Tx<'a> = Transaction<'a, Postgres>;

#[derive(Clone)]
struct App(Arc<Config>);
#[cfg(test)]
type PatSignedHook = (
    tokio::sync::oneshot::Sender<()>,
    tokio::sync::oneshot::Receiver<()>,
);
type RateKey = (Option<Uuid>, &'static str, Vec<u8>);
#[derive(Default)]
struct RateState {
    entries: HashMap<RateKey, (Instant, u32)>,
    next_expiry: Option<Instant>,
    project_entries: usize,
    per_project: HashMap<Uuid, usize>,
    #[cfg(test)]
    scans: usize,
}

struct Config {
    db: PgPool,
    rates: Mutex<RateState>,
    admin: String,
    reserved: HashSet<String>,
    domain_dns: Option<std::net::SocketAddr>,
    keys: kek::Keyring,
    passkey_decoy_key: zeroize::Zeroizing<[u8; 32]>,
    dummy_hash: String,
    password_slots: Arc<tokio::sync::Semaphore>,
    key_slots: tokio::sync::Semaphore,
    pat_key_slots: Arc<tokio::sync::Semaphore>,
    #[cfg(test)]
    pat_signed: Mutex<Option<PatSignedHook>>,
    signers: signing_keys::Signers,
}

#[derive(Debug)]
struct Error(StatusCode, &'static str);
impl App {
    fn limit(&self, project: Option<Uuid>, purpose: &'static str, subject: &str) -> Result<()> {
        let key = (project, purpose, security::digest(subject));
        self.0
            .rates
            .lock()
            .map_err(|_| Error::internal())?
            .admit(key, Instant::now())
    }
}

impl RateState {
    const CAPACITY: usize = 8192;
    const CONSOLE_RESERVED: usize = 1024;
    const PROJECT_CAPACITY: usize = Self::CAPACITY - Self::CONSOLE_RESERVED;
    const PER_PROJECT_CAPACITY: usize = 2048;
    const WINDOW: Duration = Duration::from_secs(60);

    fn is_full(&self, project: Option<Uuid>) -> bool {
        self.entries.len() >= Self::CAPACITY
            || project.is_some_and(|project| {
                self.project_entries >= Self::PROJECT_CAPACITY
                    || self.per_project.get(&project).copied().unwrap_or_default()
                        >= Self::PER_PROJECT_CAPACITY
            })
    }

    fn sweep(&mut self, now: Instant) {
        #[cfg(test)]
        {
            self.scans += 1;
        }
        self.next_expiry = None;
        self.entries.retain(|(project, _, _), (start, _)| {
            let expiry = *start + Self::WINDOW;
            if now >= expiry {
                if let Some(project) = project {
                    self.project_entries -= 1;
                    let count = self.per_project.get_mut(project).expect("tracked project");
                    *count -= 1;
                    if *count == 0 {
                        self.per_project.remove(project);
                    }
                }
                return false;
            }
            self.next_expiry = Some(self.next_expiry.map_or(expiry, |next| next.min(expiry)));
            true
        });
    }

    fn admit(&mut self, key: RateKey, now: Instant) -> Result<()> {
        if !self.entries.contains_key(&key) {
            if self.is_full(key.0) {
                if self.next_expiry.is_none_or(|expiry| now >= expiry) {
                    self.sweep(now);
                }
                if self.is_full(key.0) {
                    return Err(Error::busy());
                }
            }
            if let Some(project) = key.0 {
                self.project_entries += 1;
                *self.per_project.entry(project).or_default() += 1;
            }
        }
        let purpose = key.1;
        let entry = self.entries.entry(key).or_insert((now, 0));
        if now >= entry.0 + Self::WINDOW {
            *entry = (now, 0);
        }
        if entry.1 == 0 {
            let expiry = entry.0 + Self::WINDOW;
            self.next_expiry = Some(self.next_expiry.map_or(expiry, |next| next.min(expiry)));
        }
        let limit = match purpose {
            "oidc.authorize" => 120,
            "oauth.register" | "pat.jwt.project" => 30,
            "pat.jwt.member" => 5,
            _ => 12,
        };
        if entry.1 >= limit {
            return Err(Error::busy());
        }
        entry.1 += 1;
        Ok(())
    }
}
impl Error {
    fn internal() -> Self {
        Self(StatusCode::INTERNAL_SERVER_ERROR, "server_error")
    }
    fn bad(code: &'static str) -> Self {
        Self(StatusCode::BAD_REQUEST, code)
    }
    fn unauthorized() -> Self {
        Self(StatusCode::UNAUTHORIZED, "authentication_required")
    }
    fn forbidden() -> Self {
        Self(StatusCode::FORBIDDEN, "access_denied")
    }
    fn missing() -> Self {
        Self(StatusCode::NOT_FOUND, "not_found")
    }
    fn conflict(code: &'static str) -> Self {
        Self(StatusCode::CONFLICT, code)
    }
    fn busy() -> Self {
        Self(StatusCode::TOO_MANY_REQUESTS, "try_again_later")
    }
}
impl IntoResponse for Error {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}
impl From<sqlx::Error> for Error {
    fn from(err: sqlx::Error) -> Self {
        if let sqlx::Error::Database(db) = &err
            && db.is_unique_violation()
        {
            return Self::conflict(if db.constraint() == Some("project_groups_name") {
                "group_name_taken"
            } else {
                "already_exists"
            });
        }
        eprintln!(
            "Database operation failed (SQLSTATE {})",
            err.as_database_error()
                .and_then(|e| e.code())
                .as_deref()
                .unwrap_or("unavailable")
        );
        Self::internal()
    }
}

#[derive(Clone, Serialize, sqlx::FromRow)]
struct Project {
    id: Uuid,
    name: String,
    host: Option<String>,
    candidate_host: Option<String>,
    domain_external: bool,
    domain_operator_bound: bool,
    domain_verified: bool,
    domain_live: bool,
    domain_revision: Uuid,
    domain_deadline: Option<String>,
    state: String,
    issuer: Option<String>,
    #[serde(skip_serializing)]
    probe: String,
}
impl Project {
    fn origin(&self) -> Result<&str> {
        self.issuer.as_deref().ok_or_else(Error::missing)
    }
}
use audit_log::{AuditActor, record as audit};
fn authority(req: &Request) -> Option<Cow<'_, str>> {
    fn dns_host(value: &str) -> Option<&str> {
        let host = value.strip_suffix(":443").unwrap_or(value);
        (security::dns_labels(host) && host.parse::<Ipv4Addr>().is_err()).then_some(host)
    }

    let mut values = req.headers().get_all(header::HOST).iter();
    let host = dns_host(values.next()?.to_str().ok()?)?;
    if values.next().is_some() {
        return None;
    }
    if let Some(target) = req.uri().authority()
        && !host.eq_ignore_ascii_case(dns_host(target.as_str())?)
    {
        return None;
    }
    // Registered hostnames are stored as lowercase ASCII. The issuer still comes from storage.
    Some(if host.bytes().any(|c| c.is_ascii_uppercase()) {
        Cow::Owned(host.to_ascii_lowercase())
    } else {
        Cow::Borrowed(host)
    })
}

async fn protect(req: Request, next: Next) -> Response {
    let path = req
        .extensions()
        .get::<axum::extract::OriginalUri>()
        .map_or(req.uri(), |original| &original.0)
        .path();
    let asset = path.strip_prefix("/assets/");
    let is_asset = asset.is_some();
    let hashed = asset.is_some_and(hashed_asset);
    let mut response = next.run(req).await;
    let status = response.status();
    let headers = response.headers_mut();
    let no_store = axum::http::HeaderValue::from_static("no-store");
    if is_asset
        && matches!(
            status,
            StatusCode::OK | StatusCode::PARTIAL_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        headers.append(
            header::VARY,
            axum::http::HeaderValue::from_static("Accept-Encoding"),
        );
        if hashed {
            headers.insert(
                header::CACHE_CONTROL,
                axum::http::HeaderValue::from_static("public, max-age=31536000, immutable"),
            );
        }
    }
    if status.is_client_error() || status.is_server_error() {
        headers.insert(header::CACHE_CONTROL, no_store);
    } else {
        headers.entry(header::CACHE_CONTROL).or_insert(no_store);
    }
    headers.insert(header::REFERRER_POLICY, "no-referrer".parse().unwrap());
    headers.insert(header::X_CONTENT_TYPE_OPTIONS, "nosniff".parse().unwrap());
    headers.insert(header::CONTENT_SECURITY_POLICY, "default-src 'none'; script-src 'self'; style-src 'self' 'unsafe-inline'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'".parse().unwrap());
    response
}

fn hashed_asset(path: &str) -> bool {
    let Some((stem, extension)) = path
        .rsplit('/')
        .next()
        .and_then(|file| file.rsplit_once('.'))
    else {
        return false;
    };
    let bytes = stem.as_bytes();
    // Vite appends a hyphen and eight URL-safe hash characters to generated assets.
    !extension.eq_ignore_ascii_case("html")
        && !extension.eq_ignore_ascii_case("htm")
        && bytes.len() > 9
        && bytes[bytes.len() - 9] == b'-'
        && bytes[bytes.len() - 8..]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn csrf(headers: &HeaderMap) -> Response {
    let value = security::cookie(headers, "__Host-signstead-csrf")
        .filter(|v| v.len() == 43)
        .unwrap_or_else(security::token);
    (
        [(
            header::SET_COOKIE,
            security::set_cookie("__Host-signstead-csrf", &value, 86400),
        )],
        Json(json!({"csrf":value})),
    )
        .into_response()
}

#[derive(Deserialize)]
struct Credentials {
    email: String,
    password: String,
}

async fn password(app: &App, input: String, hash: Option<String>) -> Result<bool> {
    let permit = Arc::clone(&app.0.password_slots)
        .try_acquire_owned()
        .map_err(|_| Error::busy())?;
    let exists = hash.is_some();
    let valid = security::verify(
        input,
        hash.unwrap_or_else(|| app.0.dummy_hash.clone()),
        permit,
    )
    .await?;
    Ok(exists && valid)
}
async fn new_password(app: &App, input: String) -> Result<String> {
    let permit = Arc::clone(&app.0.password_slots)
        .try_acquire_owned()
        .map_err(|_| Error::busy())?;
    security::hash(input, permit).await
}

fn static_files(router: Router<App>, area: &str, paths: &[&str]) -> Router<App> {
    let root = std::env::var("SIGNSTEAD_UI_DIR").unwrap_or_else(|_| "frontend/dist".into());
    static_files_in(router, std::path::Path::new(&root), area, paths)
}

fn static_files_in(
    router: Router<App>,
    root: &std::path::Path,
    area: &str,
    paths: &[&str],
) -> Router<App> {
    use tower_http::services::{ServeDir, ServeFile};
    let area_root = root.join(area);
    let mut router = router.nest_service(
        "/assets",
        ServeDir::new(area_root.join("assets"))
            .append_index_html_on_directories(false)
            .precompressed_br()
            .precompressed_gzip(),
    );
    for path in paths {
        router = router.route_service(path, ServeFile::new(area_root.join(format!("{area}.html"))));
    }
    router
}

async fn ready(State(app): State<App>) -> Result<StatusCode> {
    let mut tx = app.0.db.begin().await?;
    kek::write_version(&mut tx, &app.0.keys)
        .await
        .map_err(|_| Error(StatusCode::SERVICE_UNAVAILABLE, "kek_unavailable"))?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

enum Command {
    Serve,
    Migrate,
    Bootstrap,
    RevokeRuntime,
    ResetConsole {
        email: String,
        revoke_passkeys: bool,
    },
    CheckTarget {
        maintenance_role: Option<String>,
    },
    Key(signing_keys::KeyCommand),
}

impl Command {
    fn parse(args: &[&str]) -> std::result::Result<(bool, Self), &'static str> {
        let (pg_env, args) = match args {
            ["--pg-env", rest @ ..] => (true, rest),
            _ => (false, args),
        };
        if args.contains(&"--pg-env") {
            return Err("--pg-env must appear once, before the command");
        }
        let command = match args {
            [] | ["serve"] => Self::Serve,
            ["migrate"] => Self::Migrate,
            ["bootstrap-token"] if !pg_env => Self::Bootstrap,
            ["recovery", "revoke-runtime"] => Self::RevokeRuntime,
            ["recovery", "reset-console", email]
            | ["recovery", "reset-console", email, "--revoke-passkeys"] => Self::ResetConsole {
                email: security::email(email).map_err(|_| "Invalid administrator email")?,
                revoke_passkeys: args.len() == 4,
            },
            ["recovery", "check-target"] if pg_env => Self::CheckTarget {
                maintenance_role: None,
            },
            ["recovery", "check-target", role] if pg_env => Self::CheckTarget {
                maintenance_role: Some((*role).into()),
            },
            ["key", args @ ..] if !pg_env => Self::Key(signing_keys::KeyCommand::parse(args)?),
            _ => {
                return Err(
                    "Usage: signstead serve | migrate | bootstrap-token | recovery reset-console EMAIL [--revoke-passkeys] | recovery revoke-runtime | key ...; --pg-env supports serve, migrate and recovery commands",
                );
            }
        };
        Ok((pg_env, command))
    }
}

#[tokio::main]
async fn main() -> std::result::Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (pg_env, command) = Command::parse(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    if matches!(command, Command::Bootstrap | Command::ResetConsole { .. })
        && !std::io::stdout().is_terminal()
    {
        return Err(
            "Run bootstrap-token or recovery reset-console in an interactive terminal".into(),
        );
    }
    if !pg_env {
        dotenvy::dotenv().ok();
    }
    if let Command::Key(signing_keys::KeyCommand::CheckFiles(versions)) = &command {
        kek::check_files(versions)?;
        println!("Configured KEK files are readable.");
        return Ok(());
    }
    if let Command::CheckTarget { maintenance_role } = &command {
        recovery_database::check(maintenance_role.as_deref()).await?;
        println!("Recovery database connection checked.");
        return Ok(());
    }
    let pool = PgPoolOptions::new()
        .max_connections(20)
        .acquire_timeout(Duration::from_secs(5));
    let db = if pg_env {
        pool.connect_with(recovery_database::options()?).await
    } else {
        let database_url = match std::env::var_os("DATABASE_URL_FILE") {
            Some(path) => std::fs::read_to_string(path)?,
            None => std::env::var("DATABASE_URL")?,
        };
        pool.connect(database_url.trim()).await
    }
    .map_err(|_| "Database connection failed")?;
    sqlx::migrate!().run(&db).await?;
    let bootstrap = matches!(command, Command::Bootstrap);
    let reset = match command {
        Command::Migrate => return Ok(()),
        Command::Key(action) => {
            println!("{}", action.run(&db).await?);
            return Ok(());
        }
        Command::RevokeRuntime => {
            let result = runtime_recovery::revoke(&db)
                .await
                .map_err(|error| error.1)?;
            println!("{result}");
            return Ok(());
        }
        Command::ResetConsole {
            email,
            revoke_passkeys,
        } => Some((email, revoke_passkeys)),
        _ => None,
    };
    let admin = security::host(&std::env::var("SIGNSTEAD_ADMIN_HOST")?)
        .map_err(|_| "Invalid SIGNSTEAD_ADMIN_HOST")?;
    let reserved = std::env::var("SIGNSTEAD_PROJECT_HOSTS")
        .unwrap_or_default()
        .split(',')
        .filter(|value| !value.trim().is_empty())
        .map(security::host)
        .collect::<Result<HashSet<_>>>()
        .map_err(|_| "Invalid SIGNSTEAD_PROJECT_HOSTS")?;
    if reserved.contains(&admin) {
        return Err("The admin host cannot be allocated to projects".into());
    }
    let domain_allocated: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM projects WHERE host=$1
         AND (state<>'draft' OR domain_expires_at>statement_timestamp()))",
    )
    .bind(&admin)
    .fetch_one(&db)
    .await?;
    if domain_allocated {
        return Err("The admin host is already allocated to a project".into());
    }
    if bootstrap {
        let token = console::bootstrap(&db)
            .await
            .map_err(|_| "Bootstrap unavailable")?;
        println!("https://{admin}/console/claim#token={token}");
        return Ok(());
    }
    if let Some((email, revoke_passkeys)) = reset {
        let token = console::issue_recovery(&db, &email, revoke_passkeys)
            .await
            .map_err(|_| "Recovery unavailable for this administrator")?;
        println!("https://{admin}/console/recovery#token={token}");
        return Ok(());
    }
    let keys = kek::Keyring::load()?;
    let passkey_decoy_key = kek::initialize(&db, &keys).await.map_err(|error| error.1)?;
    let password_slots = Arc::new(tokio::sync::Semaphore::new(4));
    let permit = Arc::clone(&password_slots)
        .try_acquire_owned()
        .map_err(|_| "Could not initialize password checks")?;
    let dummy_hash = security::hash(security::token(), permit)
        .await
        .map_err(|_| "Could not initialize password checks")?;
    let domain_dns = std::env::var("SIGNSTEAD_DOMAIN_DNS")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.parse::<std::net::SocketAddr>())
        .transpose()
        .map_err(|_| "SIGNSTEAD_DOMAIN_DNS must be an IP address and TCP port")?;
    let app = App(Arc::new(Config {
        db,
        rates: Mutex::default(),
        admin,
        reserved,
        domain_dns,
        keys,
        passkey_decoy_key,
        dummy_hash,
        password_slots,
        key_slots: tokio::sync::Semaphore::new(1),
        pat_key_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        #[cfg(test)]
        pat_signed: Mutex::new(None),
        signers: signing_keys::Signers::default(),
    }));
    let admin = static_files(
        console::router().merge(passkeys::router("/api/console")),
        "console",
        &[
            "/console",
            "/console/claim",
            "/console/invite",
            "/console/recovery",
            "/console/security",
            "/console/events",
        ],
    )
    .route("/", get(async || Redirect::to("/console")))
    .route_layer(middleware::from_fn_with_state(
        app.clone(),
        console::boundary,
    ))
    .layer(middleware::from_fn(protect))
    .with_state(app.clone());
    let auth = static_files(
        project::router()
            .merge(project_admin::router())
            .merge(oidc::router())
            .merge(mcp::router())
            .merge(project_recovery::router())
            .merge(passkeys::router("/api/project")),
        "auth",
        &[
            "/login",
            "/consent",
            "/invite",
            "/account",
            "/account/security",
            "/admin",
            "/recover",
        ],
    )
    .route("/", get(async || Redirect::to("/account")))
    .route_layer(middleware::from_fn_with_state(
        app.clone(),
        project::boundary,
    ))
    .layer(middleware::from_fn(protect))
    .with_state(app.clone());
    let ops = Router::new()
        .route("/healthz", get(|| async { StatusCode::NO_CONTENT }))
        .route("/readyz", get(ready))
        .with_state(app.clone());
    let admin_listener = tokio::net::TcpListener::bind(
        std::env::var("SIGNSTEAD_ADMIN_LISTEN").unwrap_or_else(|_| "127.0.0.1:8080".into()),
    )
    .await?;
    let auth_listener = tokio::net::TcpListener::bind(
        std::env::var("SIGNSTEAD_AUTH_LISTEN").unwrap_or_else(|_| "127.0.0.1:8081".into()),
    )
    .await?;
    let ops_listener = tokio::net::TcpListener::bind(
        std::env::var("SIGNSTEAD_OPS_LISTEN").unwrap_or_else(|_| "127.0.0.1:8082".into()),
    )
    .await?;
    let prune = tokio::spawn(prune(app));
    let (shutdown, signal) = tokio::sync::watch::channel(false);
    let prune_abort = prune.abort_handle();
    let notifier = tokio::spawn(async move {
        shutdown_signal().await;
        prune_abort.abort();
        let _ = shutdown.send(true);
    });
    let result = tokio::try_join!(
        axum::serve(admin_listener, admin)
            .with_graceful_shutdown(wait_for_shutdown(signal.clone())),
        axum::serve(
            auth_listener,
            auth.into_make_service_with_connect_info::<std::net::SocketAddr>()
        )
        .with_graceful_shutdown(wait_for_shutdown(signal.clone())),
        axum::serve(ops_listener, ops).with_graceful_shutdown(wait_for_shutdown(signal))
    );
    notifier.abort();
    prune.abort();
    result?;
    Ok(())
}

async fn wait_for_shutdown(mut signal: tokio::sync::watch::Receiver<bool>) {
    let _ = signal.wait_for(|shutdown| *shutdown).await;
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut terminate) => {
                tokio::select! {
                    result = tokio::signal::ctrl_c() => {
                        if let Err(error) = result {
                            eprintln!("Could not listen for SIGINT: {error}");
                            terminate.recv().await;
                        }
                    }
                    _ = terminate.recv() => {}
                }
                return;
            }
            Err(error) => eprintln!("Could not listen for SIGTERM: {error}"),
        }
    }
    if let Err(error) = tokio::signal::ctrl_c().await {
        eprintln!("Could not listen for Ctrl-C: {error}");
        std::future::pending::<()>().await;
    }
}

const PRUNE_BATCH: i64 = 1000;
const PRUNE_BATCHES_PER_TABLE: usize = 10;

async fn prune(app: App) {
    let mut interval = tokio::time::interval(Duration::from_secs(300));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        interval.tick().await;
        app.0.signers.evict_idle();
        prune_expired(&app.0.db).await;
    }
}

async fn prune_expired(db: &PgPool) {
    // The comparison value is fixed for the whole sweep so the expiry predicates
    // can use index ranges. Text preserves PostgreSQL's timestamp precision.
    let cutoff: String = match sqlx::query_scalar("SELECT clock_timestamp()::text")
        .fetch_one(db)
        .await
    {
        Ok(cutoff) => cutoff,
        Err(error) => {
            eprintln!("Could not get expiry cutoff: {error}");
            return;
        }
    };
    prune_batches(db, &cutoff, "projects",
        "WITH claims AS (
            SELECT id FROM projects WHERE state='draft' AND domain_expires_at<=$1::text::timestamptz
            LIMIT $2 FOR UPDATE SKIP LOCKED
        ) UPDATE projects p SET host=NULL,domain_expires_at=NULL,domain_txt_digest=NULL,domain_txt_envelope=NULL,
            domain_verified=false,probe='',domain_revision=gen_random_uuid() FROM claims WHERE p.id=claims.id",
    ).await;
    for table in [
        "mcp_requests",
        "mcp_codes",
        "mcp_tokens",
        "mcp_refresh_families",
        "project_recoveries",
        "console_recoveries",
        "passkey_ceremonies",
        "authorizations",
        "authorization_codes",
        "access_tokens",
        "console_sessions",
    ] {
        let idle = if table == "console_sessions" {
            " OR last_seen<=$1::text::timestamptz-interval '12 hours'"
        } else {
            ""
        };
        let statement = format!(
            "WITH expired AS (
                SELECT ctid FROM {table} WHERE expires_at<=$1::text::timestamptz{idle}
                LIMIT $2 FOR UPDATE SKIP LOCKED
            ) DELETE FROM {table} t USING expired e WHERE t.ctid=e.ctid",
        );
        prune_batches(db, &cutoff, table, &statement).await;
    }
    for has_jwk in ["TRUE", "FALSE"] {
        let statement = format!(
            "WITH doomed AS (
                SELECT id
                FROM mcp_personal_tokens
                WHERE (public_jwk IS NOT NULL) = {has_jwk}
                  AND LEAST(expires_at, revoked_at) <= $1::text::timestamptz
                ORDER BY LEAST(expires_at, revoked_at), id
                LIMIT $2
                FOR UPDATE SKIP LOCKED
            )
            DELETE FROM mcp_personal_tokens t USING doomed d WHERE t.id = d.id"
        );
        prune_batches(db, &cutoff, "mcp_personal_tokens", &statement).await;
    }
    // Keep the project-first lock order for session deletion and its cascades.
    prune_batches(db, &cutoff, "project_sessions",
        "WITH locked_projects AS MATERIALIZED (
            SELECT p.id FROM projects p WHERE EXISTS (
                SELECT 1 FROM project_sessions s WHERE s.project_id=p.id
                AND (s.expires_at<=$1::text::timestamptz
                  OR s.last_seen<=$1::text::timestamptz-interval '7 days'))
            ORDER BY p.id LIMIT $2 FOR UPDATE OF p SKIP LOCKED
        ), expired AS (
            SELECT s.ctid FROM project_sessions s JOIN locked_projects p ON s.project_id=p.id
            WHERE s.expires_at<=$1::text::timestamptz OR s.last_seen<=$1::text::timestamptz-interval '7 days'
            LIMIT $2 FOR UPDATE OF s SKIP LOCKED
        ) DELETE FROM project_sessions s USING expired e WHERE s.ctid=e.ctid",
    ).await;
    for _ in 0..PRUNE_BATCHES_PER_TABLE {
        match prune_dynamic_clients(db, &cutoff).await {
            Ok(count) if count == PRUNE_BATCH as u64 => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok(_) => break,
            Err(error) => {
                eprintln!("Could not prune expired dynamic clients: {error:?}");
                break;
            }
        }
    }
}

async fn prune_dynamic_clients(db: &PgPool, cutoff: &str) -> Result<u64> {
    const EXPIRED: &str = "c.dynamic AND NOT c.dynamic_approved
        AND c.created_at<=$1::text::timestamptz-interval '1 hour'
        AND NOT EXISTS (
            SELECT FROM mcp_requests q WHERE (q.project_id,q.client_id)=(c.project_id,c.id)
              AND q.expires_at>$1::text::timestamptz
        )";
    let mut tx = db.begin().await?;
    let projects: Vec<Uuid> = sqlx::query_scalar(&format!(
        "SELECT p.id FROM projects p WHERE EXISTS (
            SELECT FROM oauth_clients c WHERE c.project_id=p.id AND {EXPIRED}
         ) ORDER BY p.id LIMIT $2 FOR UPDATE OF p SKIP LOCKED"
    ))
    .bind(cutoff)
    .bind(PRUNE_BATCH)
    .fetch_all(&mut *tx)
    .await?;
    // A request might have committed before we acquired its project lock.
    // Recheck with a fresh snapshot before deleting any client.
    let deleted = sqlx::query(&format!(
        "WITH expired AS (
            SELECT c.ctid FROM oauth_clients c WHERE c.project_id=ANY($3) AND {EXPIRED}
            LIMIT $2
         ) DELETE FROM oauth_clients c USING expired e WHERE c.ctid=e.ctid"
    ))
    .bind(cutoff)
    .bind(PRUNE_BATCH)
    .bind(projects)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    tx.commit().await?;
    Ok(deleted)
}

async fn prune_batches(db: &PgPool, cutoff: &str, table: &str, statement: &str) {
    for _ in 0..PRUNE_BATCHES_PER_TABLE {
        let result = sqlx::query(statement)
            .bind(cutoff)
            .bind(PRUNE_BATCH)
            .execute(db)
            .await;
        match result {
            Ok(batch) if batch.rows_affected() == PRUNE_BATCH as u64 => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok(_) => break,
            Err(error) => {
                eprintln!("Could not prune expired state from {table}: {error}");
                break;
            }
        }
    }
}

#[cfg(test)]
#[test]
fn full_rate_map_rejects_new_keys_until_next_expiry() {
    let mut rates = RateState::default();
    let start = Instant::now();
    let later = start + Duration::from_secs(1);
    let capacity = RateState::CAPACITY;
    let key = |index: usize| (None, "test", index.to_be_bytes().to_vec());
    rates.admit(key(0), start).unwrap();
    for index in 1..capacity {
        rates.admit(key(index), later).unwrap();
    }
    for index in capacity..capacity + 64 {
        assert_eq!(
            rates.admit(key(index), later).unwrap_err().1,
            "try_again_later"
        );
    }
    rates.admit(key(1), later).unwrap();
    assert_eq!(rates.entries[&key(1)].1, 2);
    assert_eq!(rates.scans, 0);
    let expiry = start + RateState::WINDOW;
    assert_eq!(rates.next_expiry, Some(expiry));
    assert!(
        rates
            .admit(key(capacity), expiry - Duration::from_nanos(1))
            .is_err()
    );
    assert_eq!(rates.scans, 0);
    rates.admit(key(capacity), expiry).unwrap();
    assert!(!rates.entries.contains_key(&key(0)));
    assert_eq!(rates.entries.len(), capacity);
    assert_eq!(rates.next_expiry, Some(later + RateState::WINDOW));
    assert!(rates.admit(key(0), expiry).is_err());
    assert_eq!(rates.scans, 1);
}

#[test]
fn rate_capacity_isolated_by_project_and_console() {
    let mut rates = RateState::default();
    let now = Instant::now();
    let projects = [
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
        Uuid::new_v4(),
    ];
    let key = |project, index: usize| (project, "test", index.to_be_bytes().to_vec());
    for (index, project) in projects.into_iter().enumerate() {
        let count = if index == 3 {
            RateState::PROJECT_CAPACITY - 3 * RateState::PER_PROJECT_CAPACITY
        } else {
            RateState::PER_PROJECT_CAPACITY
        };
        for entry in 0..count {
            rates.admit(key(Some(project), entry), now).unwrap();
        }
        assert_eq!(
            rates.admit(key(Some(project), count), now).unwrap_err().0,
            StatusCode::TOO_MANY_REQUESTS
        );
        if index == 0 {
            rates.admit(key(None, 0), now).unwrap();
        }
    }
    let new_project = Uuid::new_v4();
    assert_eq!(
        rates.admit(key(Some(new_project), 0), now).unwrap_err().0,
        StatusCode::TOO_MANY_REQUESTS
    );
    for entry in 1..RateState::CONSOLE_RESERVED {
        rates.admit(key(None, entry), now).unwrap();
    }
    assert!(
        rates
            .admit(key(None, RateState::CONSOLE_RESERVED), now)
            .is_err()
    );
    rates.admit(key(Some(projects[0]), 0), now).unwrap();
    assert_eq!(rates.scans, 0);
    rates
        .admit(key(Some(new_project), 0), now + RateState::WINDOW)
        .unwrap();
    assert_eq!(rates.project_entries, 1);
    assert_eq!(rates.per_project, HashMap::from([(new_project, 1)]));
}

#[cfg(test)]
mod authority_tests {
    use super::*;
    use axum::body::Body;

    #[test]
    fn requires_one_dns_host_matching_any_request_target_authority() {
        for (target, hosts, expected) in [
            ("/", &["login.example.org"][..], Some("login.example.org")),
            ("/", &["LogIn.Example.org:443"], Some("login.example.org")),
            (
                "https://LOGIN.example.org:443/console",
                &["login.example.org"],
                Some("login.example.org"),
            ),
            (
                "https://other.example.org/console",
                &["login.example.org"],
                None,
            ),
            (
                "https://login.example.org:8443/console",
                &["login.example.org"],
                None,
            ),
            ("/", &[], None),
            ("/", &["login.example.org", "login.example.org"], None),
        ] {
            let mut request = Request::builder().uri(target).body(Body::empty()).unwrap();
            for host in hosts {
                request
                    .headers_mut()
                    .append(header::HOST, host.parse().unwrap());
            }
            assert_eq!(
                authority(&request).as_deref(),
                expected,
                "{target} {hosts:?}"
            );
        }
        for host in [
            "",
            "login.example.org:8443",
            "login.example.org:0443",
            "login.example.org:",
            "login.example.org.",
            "login.example.org ",
            "login.example.org,other.example.org",
            "user@login.example.org",
            "login%2eexample.org",
            "login_example.org",
            "127.0.0.1",
            "[::1]:443",
        ] {
            let request = Request::builder()
                .header(header::HOST, host)
                .body(Body::empty())
                .unwrap();
            assert!(authority(&request).is_none(), "{host}");
        }
    }
}
