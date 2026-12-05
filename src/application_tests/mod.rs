use crate::*;
use axum::{
    body::{Body, to_bytes},
    http::{Method, Request},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use sqlx::migrate::Migrator;
use tower::ServiceExt;
use url::Url;

const ADMIN: &str = "console.example.org";
const LOGIN: &str = "login.example.org";
const MEMBER: &str = "member@example.org";
const FORMER_DELEGATE: &str = "former-delegate@example.org";
const NEW_INSTANCE_ADMIN: &str = "another-admin@example.org";
const LOOPBACK: &str = "http://127.0.0.1:38457/return?data=%2f";
const WEBSITE_URI: &str = "https://website.example.org/callback";
const MCP_URI: &str = "https://tool.example.org/api";
const LEGACY_WEBSITE_URI: &str = "https://legacy.example.org/return?escaped=%2f";
const LEGACY_RESOURCE_URI: &str = "https://legacy-api.example.org";
const LEGACY_RESOURCE_LAUNCH: &str = "https://legacy-api.example.org/Open?escaped=%2f";
const MIGRATOR: Migrator = sqlx::migrate!();

#[derive(Clone)]
struct Browser {
    router: Router,
    host: &'static str,
    session: String,
    csrf: String,
    delivery_session: Option<Uuid>,
}
impl Browser {
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<(&str, String)>,
        cookie: &str,
        origin: Option<&str>,
        csrf: bool,
    ) -> Response {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, self.host)
            .header(
                header::COOKIE,
                format!(
                    "{}; __Host-signstead-csrf={}{}",
                    self.session, self.csrf, cookie
                ),
            );
        if let Some(origin) = origin {
            request = request.header(header::ORIGIN, origin);
        }
        if csrf {
            request = request.header("x-csrf-token", &self.csrf);
        }
        if let Some(session) = self.delivery_session {
            request = request.header("x-signstead-delivery-session", session.to_string());
        }
        let body = match body {
            Some((kind, value)) => {
                request = request.header(header::CONTENT_TYPE, kind);
                Body::from(value)
            }
            None => Body::empty(),
        };
        self.router
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
    }

    async fn get(&self, path: &str, cookie: &str) -> Response {
        self.request(Method::GET, path, None, cookie, None, false)
            .await
    }

    async fn json(&self, method: Method, path: &str, body: Value, extra_cookie: &str) -> Response {
        self.request(
            method,
            path,
            Some(("application/json", body.to_string())),
            extra_cookie,
            Some(&format!("https://{}", self.host)),
            true,
        )
        .await
    }

    async fn form(&self, path: &str, body: &[(&str, &str)]) -> Response {
        self.request(
            Method::POST,
            path,
            Some(("application/x-www-form-urlencoded", query(body))),
            "",
            None,
            false,
        )
        .await
    }

    async fn basic_form(
        &self,
        path: &str,
        client: Uuid,
        secret: &str,
        body: &[(&str, &str)],
    ) -> Response {
        let credential = STANDARD.encode(format!("{client}:{secret}"));
        let request = Request::post(path)
            .header(header::HOST, self.host)
            .header(header::AUTHORIZATION, format!("Basic {credential}"))
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Body::from(query(body)))
            .unwrap();
        self.router.clone().oneshot(request).await.unwrap()
    }

    async fn userinfo(&self, tokens: &Value) -> Response {
        let bearer = tokens["access_token"].as_str().unwrap();
        let request = Request::get("/oauth/userinfo")
            .header(header::HOST, self.host)
            .header(header::AUTHORIZATION, format!("Bearer {bearer}"))
            .body(Body::empty())
            .unwrap();
        self.router.clone().oneshot(request).await.unwrap()
    }
}

fn query(values: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(values)
        .finish()
}

fn location(response: &Response) -> Url {
    let value = response
        .headers()
        .get(header::LOCATION)
        .unwrap()
        .to_str()
        .unwrap();
    Url::parse(&format!("https://{LOGIN}"))
        .unwrap()
        .join(value)
        .unwrap()
}

fn param(url: &Url, key: &str) -> String {
    url.query_pairs()
        .find(|(name, _)| name == key)
        .unwrap()
        .1
        .into_owned()
}

#[track_caller]
fn status(response: &Response, expected: StatusCode) {
    assert_eq!(
        response.status(),
        expected,
        "headers: {:?}",
        response.headers()
    );
}

async fn json(response: Response, expected: StatusCode) -> Value {
    let code = response.status();
    let body = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    assert_eq!(code, expected, "{}", String::from_utf8_lossy(&body));
    serde_json::from_slice(&body).unwrap()
}

async fn application_revision(console: &Browser, path: &str) -> Value {
    let application = json(console.get(path, "").await, StatusCode::OK).await;
    assert!(application["revision"].is_string());
    application["revision"].clone()
}

async fn mcp_consent_context(browser: &Browser, request: &(String, String)) -> Response {
    browser
        .get(
            &format!("/api/project/mcp/consent?transaction={}", request.0),
            &request.1,
        )
        .await
}

fn authorization_path(
    client: &str,
    callback: &str,
    verifier: &str,
    prompt: &str,
    scope: &str,
    resource: Option<&str>,
) -> String {
    let challenge = security::encode(&security::digest(verifier));
    let mut values = vec![
        ("client_id", client),
        ("redirect_uri", callback),
        ("response_type", "code"),
        ("scope", scope),
        ("state", "keep"),
        ("code_challenge_method", "S256"),
        ("code_challenge", challenge.as_str()),
        ("ui_locales", "ja-JP en-GB invalid_tag zh-Hant"),
    ];
    if !prompt.is_empty() {
        values.push(("prompt", prompt));
    }
    if let Some(resource) = resource {
        values.push(("resource", resource));
    }
    format!("/oauth/authorize?{}", query(&values))
}

fn pending(response: &Response) -> (String, String) {
    let cookie = response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap();
    (
        param(&location(response), "transaction"),
        format!("; {cookie}"),
    )
}

async fn token_exchange(
    browser: &Browser,
    client: &str,
    code: &str,
    callback: &str,
    verifier: &str,
    resource: Option<&str>,
) -> Response {
    let mut fields = vec![
        ("grant_type", "authorization_code"),
        ("client_id", client),
        ("code", code),
        ("redirect_uri", callback),
        ("code_verifier", verifier),
    ];
    if let Some(resource) = resource {
        fields.push(("resource", resource));
    }
    browser.form("/oauth/token", &fields).await
}

async fn approve_resource(
    browser: &Browser,
    client: &str,
    callback: &str,
    verifier: &str,
) -> Value {
    let request = authorization_path(
        client,
        callback,
        verifier,
        "",
        "docs:read offline_access",
        Some(MCP_URI),
    );
    let (transaction, cookie) = pending(&browser.get(&request, "").await);
    let path = "/api/project/mcp/consent";
    let context = json(
        browser
            .get(&format!("{path}?transaction={transaction}"), &cookie)
            .await,
        StatusCode::OK,
    )
    .await;
    let decision = json(browser.json(Method::POST, path, json!({
        "transaction":transaction,"review":context["review"],"allow":true,"offline":true,
    }), &cookie).await, StatusCode::OK).await;
    let code = param(
        &Url::parse(decision["location"].as_str().unwrap()).unwrap(),
        "code",
    );
    json(
        token_exchange(browser, client, &code, callback, verifier, Some(MCP_URI)).await,
        StatusCode::OK,
    )
    .await
}

/// Set SIGNSTEAD_TEST_DATABASE_URL to a disposable PostgreSQL database.
async fn test_database() -> Option<(PgPool, PgPool, String)> {
    let url = std::env::var("SIGNSTEAD_TEST_DATABASE_URL").unwrap_or_default();
    if url.trim().is_empty() {
        let required = std::env::var("SIGNSTEAD_REQUIRE_TEST_DATABASE").unwrap_or_default();
        if !matches!(
            required.trim().to_ascii_lowercase().as_str(),
            "" | "0" | "false"
        ) {
            panic!(
                "SIGNSTEAD_TEST_DATABASE_URL must be set when SIGNSTEAD_REQUIRE_TEST_DATABASE is enabled"
            );
        }
        eprintln!("PostgreSQL integration skipped: SIGNSTEAD_TEST_DATABASE_URL is unset or blank");
        return None;
    }
    let schema = format!("applications_{}", Uuid::new_v4().simple());
    let control = PgPoolOptions::new()
        .max_connections(2)
        .after_connect({
            let statement = format!("SET application_name TO {schema}");
            move |conn, _| {
                let statement = statement.clone();
                Box::pin(async move { sqlx::query(&statement).execute(conn).await.map(|_| ()) })
            }
        })
        .connect(&url)
        .await
        .unwrap();
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&control)
        .await
        .unwrap();
    let db = PgPoolOptions::new()
        .after_connect({
            let search_path = format!("SET search_path TO {schema}");
            let application_name = format!("SET application_name TO {schema}");
            move |conn, _| {
                let search_path = search_path.clone();
                let application_name = application_name.clone();
                Box::pin(async move {
                    sqlx::query(&search_path).execute(&mut *conn).await?;
                    sqlx::query(&application_name).execute(conn).await?;
                    Ok(())
                })
            }
        })
        .connect(&url)
        .await
        .unwrap();
    Some((control, db, schema))
}

async fn drop_test_schema(control: PgPool, db: PgPool, schema: String) {
    db.close().await;
    sqlx::query(&format!("DROP SCHEMA {schema} CASCADE"))
        .execute(&control)
        .await
        .unwrap();
    control.close().await;
}

async fn migrate_through(db: &PgPool, version: usize) {
    assert_eq!(MIGRATOR.migrations[version - 1].version, version as i64);
    Migrator {
        migrations: Cow::Borrowed(&MIGRATOR.migrations[..version]),
        ..Migrator::DEFAULT
    }
    .run(db)
    .await
    .unwrap();
}

const TEST_KEK: [u8; 32] = [19; 32];

async fn oauth_test_app(db: &PgPool) -> App {
    oauth_test_app_with_keys(db, kek::Keyring::test_only(TEST_KEK)).await
}

async fn oauth_test_app_with_keys(db: &PgPool, keys: kek::Keyring) -> App {
    let passkey_decoy_key = kek::initialize(db, &keys).await.unwrap();
    App(Arc::new(Config {
        db: db.clone(),
        rates: Mutex::default(),
        admin: ADMIN.into(),
        reserved: HashSet::from([LOGIN.into()]),
        domain_dns: None,
        keys,
        passkey_decoy_key,
        dummy_hash: String::new(),
        password_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        key_slots: tokio::sync::Semaphore::new(1),
        pat_key_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        pat_signed: Mutex::new(None),
        signers: signing_keys::Signers::default(),
    }))
}

async fn oauth_test_project(db: &PgPool) -> (Browser, Uuid, Uuid) {
    oauth_test_project_with_ui(db, None).await
}

async fn oauth_test_project_with_ui(
    db: &PgPool,
    ui: Option<&std::path::Path>,
) -> (Browser, Uuid, Uuid) {
    let (project, member, proof, session) = seed_oauth_test_project(db).await;
    let app = oauth_test_app(db).await;
    (oauth_test_browser(app, proof, session, ui), project, member)
}

async fn seed_oauth_test_project(db: &PgPool) -> (Uuid, Uuid, String, Uuid) {
    let project = Uuid::new_v4();
    let member = Uuid::new_v4();
    let proof = security::token();
    sqlx::query(
        "INSERT INTO projects (id,name,host,state,issuer,probe,activated_at)
        VALUES ($1,'Resource isolation',$2,'active',$3,'',clock_timestamp())",
    )
    .bind(project)
    .bind(LOGIN)
    .bind(format!("https://{LOGIN}"))
    .execute(db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_users (project_id,id,email,password_hash,role)
        VALUES ($1,$2,$3,'unused','admin')",
    )
    .bind(project)
    .bind(member)
    .bind(MEMBER)
    .execute(db)
    .await
    .unwrap();
    let session: Uuid = sqlx::query_scalar(
        "INSERT INTO project_sessions (project_id,user_id,digest)
        VALUES ($1,$2,$3) RETURNING id",
    )
    .bind(project)
    .bind(member)
    .bind(security::digest(&proof))
    .fetch_one(db)
    .await
    .unwrap();
    (project, member, proof, session)
}

fn oauth_test_browser(
    app: App,
    proof: String,
    session: Uuid,
    ui: Option<&std::path::Path>,
) -> Browser {
    let mut router = project::router()
        .merge(project_admin::router())
        .merge(project_recovery::router())
        .merge(passkeys::router("/api/project"))
        .merge(oidc::router())
        .merge(mcp::router());
    if let Some(ui) = ui {
        router = static_files_in(router, ui, "auth", &["/login"]);
    }
    Browser {
        router: router
            .route_layer(middleware::from_fn_with_state(
                app.clone(),
                project::boundary,
            ))
            .layer(middleware::from_fn(protect))
            .with_state(app),
        host: LOGIN,
        session: format!("{}={proof}", project::COOKIE),
        csrf: security::token(),
        delivery_session: Some(session),
    }
}

fn link_proof(data: &Value) -> &str {
    data["url"]
        .as_str()
        .unwrap()
        .split_once("#token=")
        .unwrap()
        .1
}

const REVEAL_SECRET: &str = "/api/project/admin/secrets/reveal";
const CHANGE_SECRET: &str = "/api/project/admin/secrets";

async fn reveal_written_secret(browser: &Browser, write: &Value, kind: &str) -> String {
    assert!(write.get("secret").is_none());
    assert_eq!(write["secret_retrievable"], true);
    let response = browser
        .json(
            Method::POST,
            REVEAL_SECRET,
            json!({
                "id":write["id"],"revision":write["secret_revision"],"kind":kind
            }),
            "",
        )
        .await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    json(response, StatusCode::OK).await["secret"]
        .as_str()
        .unwrap()
        .to_owned()
}

async fn post_json(browser: &Browser, path: &str, body: Value, expected: StatusCode) -> Value {
    json(browser.json(Method::POST, path, body, "").await, expected).await
}

async fn blocked_backend(db: &PgPool, blocker: i32) -> (i32, String, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting = sqlx::query_as(
                "SELECT pid,wait_event,query FROM pg_stat_activity
                WHERE datname=current_database()
                  AND application_name=current_setting('application_name')
                  AND $1=ANY(pg_blocking_pids(pid))",
            )
            .bind(blocker)
            .fetch_optional(db)
            .await
            .unwrap();
            if let Some(waiting) = waiting {
                return waiting;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("expected PostgreSQL lock wait")
}

async fn create_revealable_pair(browser: &Browser) -> (Value, Value) {
    let client = post_json(
        browser,
        "/api/project/admin/applications",
        json!({
            "name":"Website","oidc_enabled":true,"redirect_uris":[WEBSITE_URI]
        }),
        StatusCode::OK,
    )
    .await;
    let resource = post_json(browser, "/api/project/admin/resources", json!({
        "name":"Opaque resource","uri":MCP_URI,"scopes":[{"scope":"data.read","description":"Read data"}]
    }), StatusCode::OK).await;
    (client, resource)
}

mod domains_and_handoff;
mod kek_and_secrets;
mod mcp_access_batch;
mod mcp_and_dcr;
mod migrations_and_oidc;
mod oidc_connectors;
mod personal_access_tokens;
mod project_runtime_and_clients;
