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
    let Ok(url) = std::env::var("SIGNSTEAD_TEST_DATABASE_URL") else {
        eprintln!("PostgreSQL integration skipped: SIGNSTEAD_TEST_DATABASE_URL is unset");
        return None;
    };
    let control = PgPoolOptions::new().connect(&url).await.unwrap();
    let schema = format!("applications_{}", Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE SCHEMA {schema}"))
        .execute(&control)
        .await
        .unwrap();
    let db = PgPoolOptions::new()
        .after_connect({
            let statement = format!("SET search_path TO {schema}");
            move |conn, _| {
                let statement = statement.clone();
                Box::pin(async move { sqlx::query(&statement).execute(conn).await.map(|_| ()) })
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

async fn seed_legacy_console_invites(
    tx: &mut Tx<'_>,
    admin: Uuid,
    delegate_invite: &str,
    new_admin_invite: &str,
) {
    sqlx::query(
        "INSERT INTO console_invites (digest,id,email,issuer_id,instance_admin)
        VALUES ($2,gen_random_uuid(),$3,$1,true),($4,gen_random_uuid(),$5,$1,true)",
    )
    .bind(admin)
    .bind(security::digest(delegate_invite))
    .bind(FORMER_DELEGATE)
    .bind(security::digest(new_admin_invite))
    .bind(NEW_INSTANCE_ADMIN)
    .execute(&mut **tx)
    .await
    .unwrap();
}

#[tokio::test]
async fn migrations_from_empty_database() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn migration_0025_from_0024() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    migrate_through(&db, 24).await;
    let mut seed = db.begin().await.unwrap();
    let admin: Uuid = sqlx::query_scalar(
        "INSERT INTO console_users (id,email,password_hash,instance_admin)
        VALUES (gen_random_uuid(),'admin@example.org','unused',true) RETURNING id",
    )
    .fetch_one(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO console_users (id,email,password_hash,instance_admin)
        VALUES (gen_random_uuid(),$1,'unused',false)",
    )
    .bind(FORMER_DELEGATE)
    .execute(&mut *seed)
    .await
    .unwrap();
    seed_legacy_console_invites(&mut seed, admin, &security::token(), &security::token()).await;
    seed.commit().await.unwrap();

    MIGRATOR.run(&db).await.unwrap();
    let invites: Vec<(String, bool)> = sqlx::query_as(
        "SELECT email,revoked_at IS NOT NULL FROM console_invites
        WHERE consumed_at IS NULL ORDER BY email",
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        invites,
        [
            (NEW_INSTANCE_ADMIN.into(), false),
            (FORMER_DELEGATE.into(), true)
        ]
    );
    drop_test_schema(control, db, schema).await;
}

// Drive both routers through their real middleware after upgrading a populated schema.
#[tokio::test]
async fn upgrade_and_application_protocol() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    let project = Uuid::new_v4();
    let member = Uuid::new_v4();
    let admin = Uuid::new_v4();
    let legacy_client = Uuid::new_v4();
    // Existing installations can contain IDs shared by an OIDC client and an MCP resource.
    let legacy_resource = legacy_client;
    let disabled_resource = Uuid::new_v4();
    let legacy_mcp_client = Uuid::new_v4();
    let legacy_grant = Uuid::new_v4();
    let legacy_website_secret = security::token();
    let legacy_resource_secret = security::token();
    let legacy_mcp_secret = security::token();
    let admin_session = security::token();
    let delegate_invite = security::token();
    let new_admin_invite = security::token();
    let member_session = security::token();
    let session_digest = security::digest(&member_session);
    let legacy_transaction = security::token();
    let legacy_browser = security::token();
    let legacy_code = security::token();
    let legacy_verifier = security::token();
    let legacy_access = security::token();
    let legacy_used_refresh = security::token();
    let legacy_refresh = security::token();
    let website_request = json!({
        "client_id":legacy_client,"redirect_uri":LEGACY_WEBSITE_URI,"response_type":"code",
        "scope":"openid email","code_challenge_method":"S256",
        "code_challenge":security::encode(&security::digest(&legacy_verifier)),
        "state":"legacy-state","nonce":"legacy-nonce",
    });
    let key = [19; 32];
    let kid = Uuid::new_v4();
    let (envelope, jwk) = security::signing_key(&key, 1, project, kid).await.unwrap();
    migrate_through(&db, 23).await;
    let mut seed = db.begin().await.unwrap();
    sqlx::query(
        "INSERT INTO projects (id,name,host,state,issuer,probe,activated_at)
        VALUES ($1,'Integration',$2,'active',$3,'',clock_timestamp())",
    )
    .bind(project)
    .bind(LOGIN)
    .bind(format!("https://{LOGIN}"))
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_users (project_id,id,email,password_hash)
        VALUES ($1,$2,$3,'unused')",
    )
    .bind(project)
    .bind(member)
    .bind(MEMBER)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO console_users (id,email,password_hash,instance_admin)
        VALUES ($1,'admin@example.org','unused',true)",
    )
    .bind(admin)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query("INSERT INTO console_sessions (digest,user_id) VALUES ($1,$2)")
        .bind(security::digest(&admin_session))
        .bind(admin)
        .execute(&mut *seed)
        .await
        .unwrap();
    sqlx::query("INSERT INTO project_sessions (project_id,user_id,digest) VALUES ($1,$2,$3)")
        .bind(project)
        .bind(member)
        .bind(&session_digest)
        .execute(&mut *seed)
        .await
        .unwrap();
    sqlx::query("INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk) VALUES ($1,$2,1,$3,$4)")
        .bind(project).bind(kid).bind(envelope).bind(jwk).execute(&mut *seed).await.unwrap();
    sqlx::query("INSERT INTO clients (project_id,id,name,redirect_uri,login_uri,secret_digest,token_auth_method,allow_no_pkce,
        previous_secret_digest,previous_secret_expires_at)
        VALUES ($1,$2,'Legacy website',$3,'https://legacy.example.org/login',
            $4,'client_secret_post',true,$5,clock_timestamp()+interval '1 hour')")
        .bind(project).bind(legacy_client).bind(LEGACY_WEBSITE_URI).bind(security::digest(&legacy_website_secret))
        .bind(security::digest(&security::token())).execute(&mut *seed).await.unwrap();
    sqlx::query("INSERT INTO website_grants (project_id,client_id,user_id) VALUES ($1,$2,$3)")
        .bind(project)
        .bind(legacy_client)
        .bind(member)
        .execute(&mut *seed)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO mcp_resources (project_id,id,name,uri,secret_digest)
        VALUES ($1,$2,'Legacy resource',$3,$4)",
    )
    .bind(project)
    .bind(legacy_resource)
    .bind(LEGACY_RESOURCE_URI)
    .bind(security::digest(&legacy_resource_secret))
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mcp_resources (project_id,id,name,uri,secret_digest,enabled)
        VALUES ($1,$2,'Unavailable legacy resource','https://unavailable.example.org',$3,false)",
    )
    .bind(project)
    .bind(disabled_resource)
    .bind(security::digest(&security::token()))
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query("INSERT INTO mcp_clients (project_id,id,resource_id,name,redirect_uri,secret_digest,allow_offline)
        VALUES ($1,$2,$3,'Legacy client','https://legacy-api.example.org/return?escaped=%2F',$4,true)")
        .bind(project).bind(legacy_mcp_client).bind(legacy_resource).bind(security::digest(&legacy_mcp_secret))
        .execute(&mut *seed).await.unwrap();
    sqlx::query(
        "INSERT INTO authorizations (project_id,digest,client_id,browser_digest,request,member_id)
        VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(project)
    .bind(security::digest(&legacy_transaction))
    .bind(legacy_client)
    .bind(security::digest(&legacy_browser))
    .bind(&website_request)
    .bind(member)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query("INSERT INTO authorization_codes (project_id,digest,client_id,user_id,session_digest,request)
        VALUES ($1,$2,$3,$4,$5,$6)")
        .bind(project).bind(security::digest(&legacy_code)).bind(legacy_client).bind(member)
        .bind(&session_digest).bind(&website_request).execute(&mut *seed).await.unwrap();
    sqlx::query(
        "INSERT INTO mcp_scopes (project_id,resource_id,scope,description)
        VALUES ($1,$2,'legacy.read','Legacy scope')",
    )
    .bind(project)
    .bind(legacy_resource)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mcp_client_scopes (project_id,client_id,resource_id,scope)
        VALUES ($1,$2,$3,'legacy.read')",
    )
    .bind(project)
    .bind(legacy_mcp_client)
    .bind(legacy_resource)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mcp_user_scopes (project_id,resource_id,scope,user_id)
        VALUES ($1,$2,'legacy.read',$3)",
    )
    .bind(project)
    .bind(legacy_resource)
    .bind(member)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query("INSERT INTO mcp_grants (project_id,id,user_id,client_id,resource_id,scopes,offline_approved)
        VALUES ($1,$2,$3,$4,$5,ARRAY['legacy.read'],true)")
        .bind(project).bind(legacy_grant).bind(member).bind(legacy_mcp_client).bind(legacy_resource)
        .execute(&mut *seed).await.unwrap();
    sqlx::query(
        "INSERT INTO mcp_tokens (project_id,digest,grant_id,scopes)
        VALUES ($1,$2,$3,ARRAY['legacy.read'])",
    )
    .bind(project)
    .bind(security::digest(&legacy_access))
    .bind(legacy_grant)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query("INSERT INTO mcp_refresh_families (project_id,grant_id) VALUES ($1,$2)")
        .bind(project)
        .bind(legacy_grant)
        .execute(&mut *seed)
        .await
        .unwrap();
    let used_digest = security::digest(&legacy_used_refresh);
    sqlx::query(
        "INSERT INTO mcp_refresh_tokens (project_id,digest,grant_id,used_at)
        VALUES ($1,$2,$3,clock_timestamp())",
    )
    .bind(project)
    .bind(&used_digest)
    .bind(legacy_grant)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mcp_refresh_tokens (project_id,digest,grant_id,previous_digest)
        VALUES ($1,$2,$3,$4)",
    )
    .bind(project)
    .bind(security::digest(&legacy_refresh))
    .bind(legacy_grant)
    .bind(&used_digest)
    .execute(&mut *seed)
    .await
    .unwrap();
    // A delegated console actor and an unrelated project actor share a UUID.
    sqlx::query(
        "INSERT INTO console_users (id,email,password_hash,instance_admin)
        VALUES ($1,$2,'unused',false)",
    )
    .bind(member)
    .bind(FORMER_DELEGATE)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query("INSERT INTO project_admins VALUES ($1,$2)")
        .bind(project)
        .bind(member)
        .execute(&mut *seed)
        .await
        .unwrap();
    sqlx::query("INSERT INTO console_sessions (digest,user_id) VALUES ('old-console',$1)")
        .bind(member)
        .execute(&mut *seed)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO console_recoveries (user_id,digest,expires_at)
        VALUES ($1,'old-console',clock_timestamp()+interval '30 minutes')",
    )
    .bind(member)
    .execute(&mut *seed)
    .await
    .unwrap();
    let scoped_invite: Uuid = sqlx::query_scalar(
        "INSERT INTO console_invites (digest,id,email,issuer_id,instance_admin)
        VALUES ('old-scoped',gen_random_uuid(),'scoped@example.org',$1,false) RETURNING id",
    )
    .bind(admin)
    .fetch_one(&mut *seed)
    .await
    .unwrap();
    sqlx::query("INSERT INTO console_invite_projects VALUES ($1,$2)")
        .bind(scoped_invite)
        .bind(project)
        .execute(&mut *seed)
        .await
        .unwrap();
    seed_legacy_console_invites(&mut seed, admin, &delegate_invite, &new_admin_invite).await;
    sqlx::query("INSERT INTO invites (project_id,digest,email) VALUES ($1,'old-member','old-member@example.org')")
        .bind(project).execute(&mut *seed).await.unwrap();
    sqlx::query(
        "INSERT INTO project_recoveries (project_id,user_id,digest,revoke_passkeys,issuer_id)
        VALUES ($1,$2,'old-reset',false,$2)",
    )
    .bind(project)
    .bind(member)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO passkeys (id,project_id,user_id,rp,credential_id,credential,name)
        VALUES (gen_random_uuid(),NULL,$1,$2,'console-passkey','{}','Console passkey'),
               (gen_random_uuid(),$3,$1,$4,'project-passkey','{}','Project passkey')",
    )
    .bind(member)
    .bind(ADMIN)
    .bind(project)
    .bind(LOGIN)
    .execute(&mut *seed)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO audit_events (id,project_id,project_ref,actor_id,action,target)
        VALUES (gen_random_uuid(),$1,$1,$2,'member.invited',''),
               (gen_random_uuid(),$1,$1,$2,'member.login',''),
               (gen_random_uuid(),$1,$1,$3,'domain.proposed','')",
    )
    .bind(project)
    .bind(member)
    .bind(admin)
    .execute(&mut *seed)
    .await
    .unwrap();
    seed.commit().await.unwrap();
    let eligible_scopes = || {
        sqlx::query_as::<_, (Uuid, Uuid, Uuid, Uuid, String)>(
            "SELECT project_id,resource_id,user_id,client_id,scope FROM mcp_eligible_scopes
        ORDER BY project_id,resource_id,user_id,client_id,scope",
        )
        .fetch_all(&db)
    };
    let eligible_before = eligible_scopes().await.unwrap();
    assert_eq!(
        eligible_before,
        vec![(
            project,
            legacy_resource,
            member,
            legacy_mcp_client,
            "legacy.read".into()
        )]
    );

    MIGRATOR.run(&db).await.unwrap();
    let historical_actors: Vec<(String, String, String)> =
        sqlx::query_as("SELECT action,actor_kind,actor_label FROM audit_events ORDER BY action")
            .fetch_all(&db)
            .await
            .unwrap();
    assert_eq!(
        historical_actors,
        [
            (
                "domain.proposed".into(),
                "instance".into(),
                "admin@example.org".into()
            ),
            (
                "member.invited".into(),
                "legacy_console".into(),
                FORMER_DELEGATE.into()
            ),
            ("member.login".into(), "project".into(), MEMBER.into()),
        ]
    );
    for (table, count) in [
        ("console_users", 1),
        ("console_sessions", 1),
        ("console_recoveries", 0),
        ("console_invites", 2),
        ("passkeys", 1),
        ("project_recoveries", 0),
    ] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&db)
                .await
                .unwrap(),
            count,
            "{table}"
        );
    }
    assert_eq!(
        sqlx::query_as::<_, (String, String, bool)>(
            "SELECT role,purpose,revoked_at IS NOT NULL FROM invites",
        )
        .fetch_one(&db)
        .await
        .unwrap(),
        ("member".into(), "legacy".into(), true)
    );
    assert!(
        sqlx::query(
            "INSERT INTO invites (project_id,digest,email,purpose)
        VALUES ($1,'forbidden-legacy','legacy@example.org','legacy')"
        )
        .bind(project)
        .execute(&db)
        .await
        .is_err()
    );
    assert_eq!(eligible_scopes().await.unwrap(), eligible_before);
    let app = App(Arc::new(Config {
        db: db.clone(),
        rates: Mutex::default(),
        admin: ADMIN.into(),
        reserved: HashSet::from([LOGIN.into(), "reserved.example.org".into()]),
        domain_dns: None,
        keys: kek::Keyring::test_only(key),
        passkey_decoy_key: zeroize::Zeroizing::new([0; 32]),
        dummy_hash: String::new(),
        password_slots: tokio::sync::Semaphore::new(1),
        key_slots: tokio::sync::Semaphore::new(1),
    }));
    let mut instance = Browser {
        router: console::router()
            .route_layer(middleware::from_fn_with_state(
                app.clone(),
                console::boundary,
            ))
            .with_state(app.clone()),
        host: ADMIN,
        session: format!("{}={admin_session}", console::COOKIE),
        csrf: security::token(),
        delivery_session: None,
    };
    let browser = Browser {
        router: project::router()
            .merge(project_admin::router())
            .merge(project_recovery::router())
            .merge(passkeys::router("/api/project"))
            .merge(oidc::router())
            .merge(mcp::router())
            .route(
                "/api/project/method-check",
                axum::routing::patch(async || StatusCode::NO_CONTENT)
                    .put(async || StatusCode::NO_CONTENT)
                    .delete(async || StatusCode::NO_CONTENT),
            )
            .route_layer(middleware::from_fn_with_state(
                app.clone(),
                project::boundary,
            ))
            .with_state(app.clone()),
        host: LOGIN,
        session: format!("{}={member_session}", project::COOKIE),
        csrf: security::token(),
        delivery_session: None,
    };
    let console_project = format!("/api/console/projects/{project}");
    let listing = json(
        instance.get("/api/console/projects", "").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listing["projects"][0]["needs_admin_bootstrap"], true);
    assert!(listing["projects"][0].get("probe").is_none());
    instance.delivery_session =
        Some(Uuid::parse_str(listing["current_session_id"].as_str().unwrap()).unwrap());
    let issuer =
        claim_upgraded_console_invites(&instance, &delegate_invite, &new_admin_invite).await;
    let manager = handoff_and_authority(
        &db,
        &app,
        &instance,
        &issuer,
        &browser,
        project,
        &console_project,
    )
    .await;
    let base = "/api/project/admin";
    let apps = format!("{base}/applications");
    let listed = json(manager.get(&apps, "").await, StatusCode::OK).await;
    let details = json(
        manager.get(&format!("{base}/workspace"), "").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(details["applications"], listed["applications"]);
    assert_eq!(details["clients"][0]["id"], legacy_client.to_string());
    let legacy = listed["applications"].as_array().unwrap();
    assert_eq!(legacy.len(), 3);
    assert_ne!(legacy[0]["id"], legacy[1]["id"]);
    assert_eq!(legacy[0]["resource"]["id"], legacy_resource.to_string());
    assert_eq!(legacy[0]["clients"][0]["id"], legacy_mcp_client.to_string());
    assert_eq!(
        legacy[0]["clients"][0]["redirect_uris"],
        json!(["https://legacy-api.example.org/return?escaped=%2F"])
    );
    assert_eq!(legacy[0]["clients"][0]["scopes"], json!(["legacy.read"]));
    assert_eq!(legacy[0]["enabled"], true);
    assert_eq!(legacy[0]["launch_url"], Value::Null);
    assert_eq!(legacy[1]["oidc"]["id"], legacy_client.to_string());
    assert_eq!(legacy[1]["oidc"]["allow_no_pkce"], true);
    assert_eq!(legacy[1]["oidc"]["consent_mode"], "implicit");
    assert_eq!(
        legacy[1]["oidc"]["redirect_uris"],
        json!(["https://legacy.example.org/return?escaped=%2f"])
    );
    assert_eq!(legacy[1]["launch_url"], "https://legacy.example.org/login");
    assert!(legacy[1]["oidc"]["previous_secret_expires_at"].is_string());
    assert_eq!(legacy[2]["resource"]["id"], disabled_resource.to_string());
    assert_eq!(legacy[2]["enabled"], false);

    let transaction_cookie =
        format!("; __Host-signstead-authorization-{legacy_transaction}={legacy_browser}");
    let context = json(
        browser
            .get(
                &format!("/api/project/authorization?transaction={legacy_transaction}"),
                &transaction_cookie,
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(context["status"], "ready");
    let continued = browser
        .get(
            &format!(
                "/oauth/continue?transaction={legacy_transaction}&review={}",
                context["review"].as_str().unwrap()
            ),
            &transaction_cookie,
        )
        .await;
    status(&continued, StatusCode::SEE_OTHER);
    let callback = location(&continued);
    assert_eq!(param(&callback, "state"), "legacy-state");
    let continued_code = param(&callback, "code");
    for code in [&legacy_code, &continued_code] {
        let tokens = json(
            browser
                .form(
                    "/oauth/token",
                    &[
                        ("grant_type", "authorization_code"),
                        ("client_id", &legacy_client.to_string()),
                        ("client_secret", &legacy_website_secret),
                        ("redirect_uri", LEGACY_WEBSITE_URI),
                        ("code", code),
                        ("code_verifier", &legacy_verifier),
                    ],
                )
                .await,
            StatusCode::OK,
        )
        .await;
        assert!(tokens["id_token"].is_string());
        assert!(tokens["access_token"].is_string());
        assert_eq!(tokens["scope"], "openid email");
    }
    let introspected = json(
        browser
            .basic_form(
                "/oauth/introspect",
                legacy_resource,
                &legacy_resource_secret,
                &[("token", &legacy_access)],
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(introspected["active"], true);
    assert_eq!(introspected["aud"], LEGACY_RESOURCE_URI);
    assert_eq!(introspected["scope"], "legacy.read");
    let refresh = async |token: &str| {
        browser
            .basic_form(
                "/oauth/token",
                legacy_mcp_client,
                &legacy_mcp_secret,
                &[
                    ("grant_type", "refresh_token"),
                    ("resource", LEGACY_RESOURCE_URI),
                    ("refresh_token", token),
                ],
            )
            .await
    };
    let rotated = json(refresh(&legacy_refresh).await, StatusCode::OK).await;
    let next_refresh = rotated["refresh_token"].as_str().unwrap();
    assert_ne!(next_refresh, legacy_refresh);
    assert!(rotated["access_token"].is_string());
    assert_eq!(rotated["scope"], "legacy.read");
    assert!(sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT FROM mcp_refresh_tokens t JOIN mcp_refresh_tokens p
        ON (p.project_id,p.grant_id,p.digest)=(t.project_id,t.grant_id,t.previous_digest)
        WHERE t.project_id=$1 AND t.digest=$2 AND p.digest=$3 AND p.used_at IS NOT NULL AND t.used_at IS NULL)",
    ).bind(project).bind(security::digest(next_refresh)).bind(security::digest(&legacy_refresh))
        .fetch_one(&db).await.unwrap());
    let replay = json(refresh(&legacy_used_refresh).await, StatusCode::BAD_REQUEST).await;
    assert_eq!(replay["error"], "invalid_grant");

    let invalid = json(manager.json(Method::POST, &apps, json!({
        "type":"oidc","name":"localhost","client_type":"native_public","redirect_uris":["http://localhost/callback"]
    }), "").await, StatusCode::BAD_REQUEST).await;
    assert_eq!(invalid["error"], "loopback_ip_literal_required");
    let created = json(
        manager
            .json(
                Method::POST,
                &apps,
                json!({
                    "type":"oidc","name":"Native website","client_type":"native_public",
                    "redirect_uris":["http://127.0.0.1:1100/return?data=%2f", WEBSITE_URI],
                    "launch_url":"https://portal.example.org/open",
                }),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(created["secret"], Value::Null);
    let site = format!("{apps}/{}", created["id"].as_str().unwrap());
    let client = created["credential_id"].as_str().unwrap();
    let result = manager
        .json(
            Method::POST,
            &format!("{base}/grant"),
            json!({
                "client_id": client,"user_id":member,"allow":true,
            }),
            "",
        )
        .await;
    status(&result, StatusCode::NO_CONTENT);

    let account = json(
        browser.get("/api/project/account", "").await,
        StatusCode::OK,
    )
    .await;
    assert!(
        account["apps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|app| app["launch_url"] == "https://portal.example.org/open")
    );
    assert_eq!(account["connections"], json!([]));
    for discovery in [
        "/.well-known/openid-configuration",
        "/.well-known/oauth-authorization-server",
    ] {
        let body = json(browser.get(discovery, "").await, StatusCode::OK).await;
        assert!(
            body["token_endpoint_auth_methods_supported"]
                .as_array()
                .unwrap()
                .contains(&json!("none"))
        );
    }

    let verifier = security::token();
    let authorize = |uri: &str, prompt: &str, scope: &str| {
        authorization_path(client, uri, &verifier, prompt, scope, None)
    };
    let silent = browser
        .get(&authorize(LOOPBACK, "none", "openid email"), "")
        .await;
    assert_eq!(location(&silent).port(), Some(38457));
    let code = param(&location(&silent), "code");
    for (callback, proof) in [(WEBSITE_URI, verifier.as_str()), (LOOPBACK, "wrong")] {
        let response = token_exchange(&browser, client, &code, callback, proof, None).await;
        assert_eq!(
            json(response, StatusCode::BAD_REQUEST).await["error"],
            "invalid_grant"
        );
    }
    let response = token_exchange(&browser, client, &code, LOOPBACK, &verifier, None).await;
    let token = json(response, StatusCode::OK).await;
    assert!(token["id_token"].is_string());
    let access = token["access_token"].as_str().unwrap();
    status(
        &browser
            .form("/oauth/revoke", &[("client_id", client), ("token", access)])
            .await,
        StatusCode::OK,
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM access_tokens WHERE digest=$1")
            .bind(security::digest(access))
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let live_code = param(
        &location(
            &browser
                .get(&authorize(WEBSITE_URI, "none", "openid"), "")
                .await,
        ),
        "code",
    );
    let live_token = json(
        token_exchange(&browser, client, &live_code, WEBSITE_URI, &verifier, None).await,
        StatusCode::OK,
    )
    .await;
    let stale_code = param(
        &location(
            &browser
                .get(&authorize(LOOPBACK, "none", "openid"), "")
                .await,
        ),
        "code",
    );

    let body = json!({"revision":created["revision"],"consent_mode":"explicit"});
    for method in [Method::PATCH, Method::PUT, Method::DELETE] {
        let path = "/api/project/method-check";
        let valid_origin = format!("https://{LOGIN}");
        for (origin, csrf) in [
            (valid_origin.as_str(), false),
            ("https://other.example.org", true),
        ] {
            let rejected = browser
                .request(method.clone(), path, None, "", Some(origin), csrf)
                .await;
            status(&rejected, StatusCode::FORBIDDEN);
        }
        let accepted = browser
            .request(method.clone(), path, None, "", Some(&valid_origin), true)
            .await;
        status(&accepted, StatusCode::NO_CONTENT);
        for (origin, csrf) in [
            (Some("https://other.example.org"), true),
            (Some("https://console.example.org"), false),
        ] {
            let response = manager
                .request(
                    method.clone(),
                    &site,
                    Some(("application/json", body.to_string())),
                    "",
                    origin,
                    csrf,
                )
                .await;
            status(&response, StatusCode::FORBIDDEN);
        }
    }
    sqlx::query(
        "UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id=$1",
    )
    .bind(manager.delivery_session.unwrap())
    .execute(&db)
    .await
    .unwrap();
    let stale = json(
        manager.json(Method::PATCH, &site, body.clone(), "").await,
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(stale["error"], "recent_login_required");
    sqlx::query("UPDATE project_sessions SET authenticated_at=clock_timestamp() WHERE id=$1")
        .bind(manager.delivery_session.unwrap())
        .execute(&db)
        .await
        .unwrap();
    let updated = json(
        manager.json(Method::PATCH, &site, body.clone(), "").await,
        StatusCode::OK,
    )
    .await;
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT FROM access_tokens WHERE digest=$1)")
            .bind(security::digest(
                live_token["access_token"].as_str().unwrap()
            ))
            .fetch_one(&db)
            .await
            .unwrap()
    );
    let clash = json(
        manager.json(Method::PATCH, &site, body, "").await,
        StatusCode::CONFLICT,
    )
    .await;
    assert_eq!(clash["error"], "application_changed");
    let old = token_exchange(&browser, client, &stale_code, LOOPBACK, &verifier, None).await;
    assert_eq!(
        json(old, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    let silent = browser
        .get(&authorize(WEBSITE_URI, "none", "openid email"), "")
        .await;
    assert_eq!(param(&location(&silent), "error"), "consent_required");

    let interactive = browser
        .get(&authorize(LOOPBACK, "", "openid email"), "")
        .await;
    assert_eq!(
        param(&location(&interactive), "ui_locales"),
        "ja-JP en-GB zh-Hant"
    );
    let (transaction, cookie) = pending(&interactive);
    let context = json(
        browser
            .get(
                &format!("/api/project/authorization?transaction={transaction}"),
                &cookie,
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(context["application"], "Native website");
    assert_eq!(context["email"], MEMBER);
    assert_eq!(context["status"], "consent_required");
    assert_eq!(context["scopes"], json!(["openid", "email"]));
    let continue_path = format!(
        "/oauth/continue?transaction={transaction}&review={}",
        context["review"].as_str().unwrap()
    );
    assert_eq!(
        location(&browser.get(&continue_path, &cookie).await).path(),
        "/login"
    );
    let decided = json(
        browser
            .json(
                Method::POST,
                "/api/project/authorization/decision",
                json!({"transaction":transaction,"review":context["review"],"decision":"approve"}),
                &cookie,
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let consent_code = param(
        &Url::parse(decided["location"].as_str().unwrap()).unwrap(),
        "code",
    );
    let response = token_exchange(&browser, client, &consent_code, LOOPBACK, &verifier, None).await;
    json(response, StatusCode::OK).await;
    let account = json(
        browser.get("/api/project/account", "").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(account["connections"][0]["kind"], "website");
    assert!(
        location(
            &browser
                .get(&authorize(WEBSITE_URI, "none", "openid email"), "")
                .await
        )
        .query_pairs()
        .any(|(key, _)| key == "code")
    );
    assert_eq!(
        param(
            &location(
                &browser
                    .get(&authorize(WEBSITE_URI, "none", "openid profile"), "")
                    .await
            ),
            "error"
        ),
        "consent_required"
    );

    let forced = browser
        .get(&authorize(WEBSITE_URI, "consent", "openid email"), "")
        .await;
    let (transaction, cookie) = pending(&forced);
    let info_path = format!("/api/project/authorization?transaction={transaction}");
    let context = json(browser.get(&info_path, &cookie).await, StatusCode::OK).await;
    assert_eq!(context["status"], "consent_required");
    let denied = json(
        browser
            .json(
                Method::POST,
                "/api/project/authorization/decision",
                json!({"transaction":transaction,"review":context["review"],"decision":"deny"}),
                &cookie,
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        param(
            &Url::parse(denied["location"].as_str().unwrap()).unwrap(),
            "error"
        ),
        "access_denied"
    );
    status(
        &browser.get(&info_path, &cookie).await,
        StatusCode::BAD_REQUEST,
    );
    for endpoint in ["audit", "audit/export"] {
        let events = json(
            manager
                .get(
                    &format!("{base}/{endpoint}?outcome=denied&action=oidc.consent_denied"),
                    "",
                )
                .await,
            StatusCode::OK,
        )
        .await;
        let events = events["events"].as_array().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0]["action"], "oidc.consent_denied");
        assert_eq!(events[0]["result"], "denied");
    }

    let removed_pending = pending(
        &browser
            .get(&authorize(LOOPBACK, "consent", "openid"), "")
            .await,
    );
    let removed_code = param(
        &location(
            &browser
                .get(&authorize(LOOPBACK, "none", "openid"), "")
                .await,
        ),
        "code",
    );
    let retained_code = param(
        &location(
            &browser
                .get(&authorize(WEBSITE_URI, "none", "openid"), "")
                .await,
        ),
        "code",
    );
    let changed = json(
        manager
            .json(
                Method::PATCH,
                &site,
                json!({
                    "revision":updated["revision"],"redirect_uris":[WEBSITE_URI],"launch_url":null
                }),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    status(
        &browser
            .get(
                &format!(
                    "/api/project/authorization?transaction={}",
                    removed_pending.0
                ),
                &removed_pending.1,
            )
            .await,
        StatusCode::BAD_REQUEST,
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM authorization_codes WHERE digest=$1")
            .bind(security::digest(&removed_code))
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let exchange = token_exchange(
        &browser,
        client,
        &retained_code,
        WEBSITE_URI,
        &verifier,
        None,
    )
    .await;
    json(exchange, StatusCode::OK).await;
    let account = json(
        browser.get("/api/project/account", "").await,
        StatusCode::OK,
    )
    .await;
    assert!(
        !account["apps"]
            .as_array()
            .unwrap()
            .iter()
            .any(|app| app["id"] == created["id"])
    );
    status(
        &browser
            .json(
                Method::POST,
                "/api/project/authorization/disconnect",
                json!({"id":client,"account_id":member}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    let silent = browser
        .get(&authorize(WEBSITE_URI, "none", "openid"), "")
        .await;
    assert_eq!(param(&location(&silent), "error"), "consent_required");
    let pending_at_disable = pending(&browser.get(&authorize(WEBSITE_URI, "", "openid"), "").await);
    let disabled = json(
        manager
            .json(
                Method::PATCH,
                &site,
                json!({
                    "revision":changed["revision"],"enabled":false
                }),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    status(
        &browser
            .get(
                &format!(
                    "/api/project/authorization?transaction={}",
                    pending_at_disable.0
                ),
                &pending_at_disable.1,
            )
            .await,
        StatusCode::BAD_REQUEST,
    );
    let denied = browser.get(&authorize(WEBSITE_URI, "", "openid"), "").await;
    assert_eq!(param(&location(&denied), "error"), "unauthorized_client");
    status(
        &manager
            .json(
                Method::DELETE,
                &site,
                json!({"revision":disabled["revision"]}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    status(&manager.get(&site, "").await, StatusCode::NOT_FOUND);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM website_grants WHERE client_id=$1")
            .bind(client.parse::<Uuid>().unwrap())
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );

    let read_scope = json!({"scope":"docs:read","description":"Read docs"});
    let write_scope = json!({"scope":"docs:write","description":"Write docs"});
    let service = json(manager.json(Method::POST, &apps, json!({
        "type":"resource","name":"Resource","uri":MCP_URI,"scopes":[read_scope, write_scope]
    }), "").await, StatusCode::OK).await;
    let service_path = format!("{apps}/{}", service["id"].as_str().unwrap());
    let clients_path = format!("{service_path}/resource/clients");
    let allow_scope = async |scope| {
        let result = manager.json(Method::POST, &format!("{base}/mcp/access"), json!({
            "resource":service["credential_id"],"scope":scope,"kind":"member","subject":member,"allow":true,
        }), "").await;
        status(&result, StatusCode::NO_CONTENT);
    };
    allow_scope("docs:read").await;
    allow_scope("docs:write").await;
    let tool = json(manager.json(Method::POST, &clients_path, json!({
        "revision":service["revision"],
        "name":"CLI","client_type":"native_public","redirect_uris":["http://[::1]/callback"],
        "allow_offline":true,"scopes":["docs:read","docs:write"],
    }), "").await, StatusCode::OK).await;
    assert_eq!(tool["secret"], Value::Null);
    let stale_delete = manager
        .json(
            Method::DELETE,
            &service_path,
            json!({
                "revision":service["revision"],
            }),
            "",
        )
        .await;
    assert_eq!(
        json(stale_delete, StatusCode::CONFLICT).await["error"],
        "application_changed"
    );
    let client = tool["id"].as_str().unwrap();
    let client_path = format!("{clients_path}/{client}");
    let callback = "http://[::1]:31372/callback";
    let revision = application_revision(&manager, &service_path).await;
    let original_redirects = json!(["http://[::1]/callback"]);
    let update_client = manager
        .json(
            Method::PATCH,
            &client_path,
            json!({
                "revision":revision,"redirect_uris":original_redirects,"name":"Updated CLI",
            }),
            "",
        )
        .await;
    status(&update_client, StatusCode::NO_CONTENT);
    let stale_update = manager
        .json(
            Method::PATCH,
            &client_path,
            json!({
                "revision":revision,"redirect_uris":["https://changed.example.org/cb"],
            }),
            "",
        )
        .await;
    assert_eq!(
        json(stale_update, StatusCode::CONFLICT).await["error"],
        "application_changed"
    );

    let revision = application_revision(&manager, &service_path).await;
    let sibling_callback = "https://sibling.example.org/cb";
    let sibling = json(manager.json(Method::POST, &clients_path, json!({
        "revision":revision,"name":"Sibling","client_type":"confidential_web","redirect_uris":[sibling_callback],
        "scopes":["docs:read","docs:write"],
    }), "").await, StatusCode::OK).await;
    let sibling = sibling["id"].as_str().unwrap();
    let before = json(manager.get(&service_path, "").await, StatusCode::OK).await;
    assert_ne!(before["revision"], revision);

    for (endpoint, body) in [
        (
            "status",
            json!({
                "revision":revision,"kind":"resource","id":service["credential_id"],"enabled":false,
            }),
        ),
        (
            "status",
            json!({
                "revision":revision,"kind":"client","id":sibling,"enabled":false,
            }),
        ),
        (
            "offline",
            json!({"revision":revision,"id":client,"allowed":false}),
        ),
    ] {
        let response = manager
            .json(Method::POST, &format!("{base}/mcp/{endpoint}"), body, "")
            .await;
        assert_eq!(
            json(response, StatusCode::CONFLICT).await["error"],
            "application_changed"
        );
        assert_eq!(
            json(manager.get(&service_path, "").await, StatusCode::OK).await,
            before
        );
    }

    let request_consent = async |client: &str, callback: &str, scope: &str| {
        let path = authorization_path(client, callback, &verifier, "", scope, Some(MCP_URI));
        let response = browser.get(&path, "").await;
        status(&response, StatusCode::SEE_OTHER);
        pending(&response)
    };

    for narrow_resource in [false, true] {
        let removed = request_consent(client, callback, "docs:read docs:write").await;
        let removed_context = json(
            mcp_consent_context(&browser, &removed).await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(removed_context["status"], "consent");
        let retained = request_consent(client, callback, "docs:read").await;
        let sibling_scope = if narrow_resource {
            "docs:read"
        } else {
            "docs:write"
        };
        let sibling_pending = request_consent(sibling, sibling_callback, sibling_scope).await;
        let revision = application_revision(&manager, &service_path).await;
        if narrow_resource {
            json(
                manager
                    .json(
                        Method::PATCH,
                        &service_path,
                        json!({
                            "revision":revision,"scopes":[read_scope],
                        }),
                        "",
                    )
                    .await,
                StatusCode::OK,
            )
            .await;
            let revision = application_revision(&manager, &service_path).await;
            json(
                manager
                    .json(
                        Method::PATCH,
                        &service_path,
                        json!({
                            "revision":revision,"scopes":[read_scope, write_scope],
                        }),
                        "",
                    )
                    .await,
                StatusCode::OK,
            )
            .await;
            allow_scope("docs:write").await;
        } else {
            status(
                &manager
                    .json(
                        Method::PATCH,
                        &client_path,
                        json!({
                            "revision":revision,"scopes":["docs:read"],
                        }),
                        "",
                    )
                    .await,
                StatusCode::NO_CONTENT,
            );
        }
        let revision = application_revision(&manager, &service_path).await;
        status(
            &manager
                .json(
                    Method::PATCH,
                    &client_path,
                    json!({
                        "revision":revision,"scopes":["docs:read","docs:write"],
                    }),
                    "",
                )
                .await,
            StatusCode::NO_CONTENT,
        );
        assert_eq!(
            json(
                mcp_consent_context(&browser, &removed).await,
                StatusCode::BAD_REQUEST
            )
            .await["error"],
            "invalid_authorization"
        );
        let stale_approval = browser
            .json(
                Method::POST,
                "/api/project/mcp/consent",
                json!({
                    "transaction":removed.0,"review":removed_context["review"],"allow":true,
                }),
                &removed.1,
            )
            .await;
        status(&stale_approval, StatusCode::BAD_REQUEST);
        for request in [&retained, &sibling_pending] {
            let context = json(mcp_consent_context(&browser, request).await, StatusCode::OK).await;
            assert_eq!(context["status"], "consent");
        }
    }

    let token = approve_resource(&browser, client, callback, &verifier).await;
    let refresh = token["refresh_token"].as_str().unwrap();
    let refreshed = json(
        browser
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("resource", MCP_URI),
                    ("client_id", client),
                    ("refresh_token", refresh),
                ],
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let refresh = refreshed["refresh_token"].as_str().unwrap();
    status(
        &browser
            .form(
                "/oauth/revoke",
                &[("client_id", client), ("token", refresh)],
            )
            .await,
        StatusCode::OK,
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mcp_refresh_families")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let token = approve_resource(&browser, client, callback, &verifier).await;
    assert!(token["refresh_token"].is_string());
    let path = "/api/project/mcp/consent";
    let pending_on_delete = pending(
        &browser
            .get(
                &authorization_path(client, callback, &verifier, "", "docs:read", Some(MCP_URI)),
                "",
            )
            .await,
    );
    let revision = application_revision(&manager, &service_path).await;
    status(
        &manager
            .json(
                Method::DELETE,
                &client_path,
                json!({"revision":revision}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    let stale_delete = manager
        .json(
            Method::DELETE,
            &service_path,
            json!({
                "revision":revision,
            }),
            "",
        )
        .await;
    assert_eq!(
        json(stale_delete, StatusCode::CONFLICT).await["error"],
        "application_changed"
    );
    let revision = application_revision(&manager, &service_path).await;
    status(
        &browser
            .get(
                &format!("{path}?transaction={}", pending_on_delete.0),
                &pending_on_delete.1,
            )
            .await,
        StatusCode::BAD_REQUEST,
    );
    status(
        &manager
            .json(
                Method::DELETE,
                &service_path,
                json!({"revision":revision}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );

    for table in [
        "mcp_requests",
        "mcp_grants",
        "mcp_codes",
        "mcp_tokens",
        "mcp_refresh_families",
        "mcp_refresh_tokens",
    ] {
        assert!(
            !sqlx::query_scalar::<_, bool>(&format!("SELECT EXISTS (SELECT FROM {table})"))
                .fetch_one(&db)
                .await
                .unwrap(),
            "{table}"
        );
    }
    let revoked = runtime_recovery::revoke(&db).await.unwrap();
    assert_eq!(revoked["changed"], true);
    assert_eq!(
        runtime_recovery::revoke(&db).await.unwrap()["changed"],
        false
    );
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM applications")
            .fetch_one(&db)
            .await
            .unwrap(),
        3
    );

    drop_test_schema(control, db, schema).await;
}

const ADMIN_PASSWORD: &str = "project test administration passphrase";
const PEER_EMAIL: &str = "peer@example.org";
const INVITE_PREVIEW: &str = "/api/project/invite";
const RECOVERY_PREVIEW: &str = "/api/project/recover";

fn link_proof(data: &Value) -> &str {
    data["url"]
        .as_str()
        .unwrap()
        .split_once("#token=")
        .unwrap()
        .1
}

fn session_cookie(response: &Response) -> String {
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

async fn project_session(browser: &Browser, response: Response) -> Browser {
    let mut authenticated = Browser {
        session: session_cookie(&response),
        delivery_session: None,
        ..browser.clone()
    };
    let account = json(
        authenticated.get("/api/project/account", "").await,
        StatusCode::OK,
    )
    .await;
    authenticated.delivery_session =
        Some(Uuid::parse_str(account["current_session_id"].as_str().unwrap()).unwrap());
    authenticated
}

async fn post_json(browser: &Browser, path: &str, body: Value, expected: StatusCode) -> Value {
    json(browser.json(Method::POST, path, body, "").await, expected).await
}

async fn claim_upgraded_console_invites(
    instance: &Browser,
    delegate_invite: &str,
    new_admin_invite: &str,
) -> Browser {
    let mut anonymous = Browser {
        session: String::new(),
        delivery_session: None,
        ..instance.clone()
    };
    let preview = "/api/console/admin-invite";
    let accept = "/api/console/admin-invite/accept";
    assert_eq!(
        post_json(
            &anonymous,
            preview,
            json!({"token":delegate_invite}),
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid_admin_invite"
    );
    assert_eq!(
        post_json(
            &anonymous,
            accept,
            json!({"token":delegate_invite,"password":ADMIN_PASSWORD}),
            StatusCode::BAD_REQUEST,
        )
        .await["error"],
        "invalid_admin_invite"
    );
    assert_eq!(
        post_json(
            &anonymous,
            preview,
            json!({"token":new_admin_invite}),
            StatusCode::OK
        )
        .await,
        json!({"email":NEW_INSTANCE_ADMIN,"existing":false})
    );
    let accepted = anonymous
        .json(
            Method::POST,
            accept,
            json!({"token":new_admin_invite,"password":ADMIN_PASSWORD}),
            "",
        )
        .await;
    status(&accepted, StatusCode::NO_CONTENT);
    anonymous.session = session_cookie(&accepted);
    let listing = json(
        anonymous.get("/api/console/projects", "").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(listing["email"], NEW_INSTANCE_ADMIN);
    anonymous.delivery_session =
        Some(Uuid::parse_str(listing["current_session_id"].as_str().unwrap()).unwrap());
    anonymous
}

async fn login_project_admin(anonymous: &Browser, email: &str) -> Browser {
    let response = anonymous
        .json(
            Method::POST,
            "/api/project/login",
            json!({"email":email,"password":ADMIN_PASSWORD,"next":"/admin"}),
            "",
        )
        .await;
    status(&response, StatusCode::OK);
    project_session(anonymous, response).await
}

async fn issue_project_links(
    issuer: &Browser,
    recovery_target: Uuid,
) -> Vec<(&'static str, Value)> {
    let mut links = Vec::new();
    for (email, role) in [
        ("coadmin@example.org", "admin"),
        ("invitee@example.org", "member"),
    ] {
        let invitation = post_json(
            issuer,
            "/api/project/admin/invite",
            json!({"email":email,"role":role}),
            StatusCode::OK,
        )
        .await;
        links.push((INVITE_PREVIEW, invitation));
    }
    let recovery = post_json(
        issuer,
        "/api/project/admin/recover",
        json!({"user":recovery_target}),
        StatusCode::OK,
    )
    .await;
    links.push((RECOVERY_PREVIEW, recovery));
    links
}

async fn check_project_links(browser: &Browser, links: &[(&str, Value)], expected: StatusCode) {
    for (path, link) in links {
        let result = post_json(browser, path, json!({"token":link_proof(link)}), expected).await;
        if expected == StatusCode::BAD_REQUEST {
            let error = if *path == INVITE_PREVIEW {
                "invalid_invite"
            } else {
                "invalid_member_recovery"
            };
            assert_eq!(result["error"], error);
        }
    }
}

async fn disabled_project_admin_links(
    manager: &Browser,
    peer: &Browser,
    anonymous: &Browser,
    instance: &Browser,
    instance_path: &str,
    peer_id: &Value,
    member_id: Uuid,
) -> Browser {
    let mut links = issue_project_links(peer, member_id).await;
    for (preview, endpoint, payload) in [
        (
            INVITE_PREVIEW,
            "admin-invites",
            json!({"email":PEER_EMAIL,"request_id":Uuid::new_v4()}),
        ),
        (
            RECOVERY_PREVIEW,
            "admin-recoveries",
            json!({"user":peer_id}),
        ),
    ] {
        let link = post_json(
            instance,
            &format!("{instance_path}/{endpoint}"),
            payload,
            StatusCode::OK,
        )
        .await;
        links.push((preview, link));
    }
    check_project_links(anonymous, &links, StatusCode::OK).await;
    for disabled in [true, false] {
        status(
            &manager
                .json(
                    Method::POST,
                    "/api/project/admin/member/status",
                    json!({"id":peer_id,"disabled":disabled}),
                    "",
                )
                .await,
            StatusCode::NO_CONTENT,
        );
        status(
            &peer.get("/api/project/account", "").await,
            StatusCode::UNAUTHORIZED,
        );
        check_project_links(anonymous, &links, StatusCode::BAD_REQUEST).await;
    }
    login_project_admin(anonymous, PEER_EMAIL).await
}

async fn compromise_recovery_revokes_project_links(
    anonymous: &Browser,
    issuer: &Browser,
    endpoint: &str,
    peer: Browser,
    peer_id: &Value,
    member_id: Uuid,
) -> Browser {
    let before_issue = issue_project_links(&peer, member_id).await;
    check_project_links(anonymous, &before_issue, StatusCode::OK).await;
    let reset = post_json(
        issuer,
        endpoint,
        json!({"user":peer_id,"revoke_passkeys":true}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(reset["revoke_passkeys"], true);
    status(
        &peer.get("/api/project/account", "").await,
        StatusCode::UNAUTHORIZED,
    );
    check_project_links(anonymous, &before_issue, StatusCode::BAD_REQUEST).await;

    let peer = login_project_admin(anonymous, PEER_EMAIL).await;
    let before_finish = issue_project_links(&peer, member_id).await;
    check_project_links(anonymous, &before_finish, StatusCode::OK).await;
    let finished = anonymous
        .json(
            Method::POST,
            "/api/project/recover/finish",
            json!({"token":link_proof(&reset),"password":ADMIN_PASSWORD}),
            "",
        )
        .await;
    status(&finished, StatusCode::NO_CONTENT);
    status(
        &peer.get("/api/project/account", "").await,
        StatusCode::UNAUTHORIZED,
    );
    check_project_links(anonymous, &before_finish, StatusCode::BAD_REQUEST).await;
    let recovered = project_session(anonymous, finished).await;
    status(
        &recovered.get("/api/project/admin/workspace", "").await,
        StatusCode::OK,
    );
    recovered
}

async fn blocked_backend(db: &PgPool, blocker: i32) -> (i32, String, String) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let waiting = sqlx::query_as(
                "SELECT pid,wait_event,query FROM pg_stat_activity
                WHERE datname=current_database() AND $1=ANY(pg_blocking_pids(pid))",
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

async fn concurrent_instance_disable_and_project_demotion(
    db: &PgPool,
    project: Uuid,
    instance: &Browser,
    manager: &Browser,
    incoming_invite: &Value,
    demotion: Value,
) {
    let issuer_id: Uuid = sqlx::query_scalar("SELECT id FROM console_users WHERE email=$1")
        .bind(NEW_INSTANCE_ADMIN)
        .fetch_one(db)
        .await
        .unwrap();
    // Hold the invite row so instance revocation is still in flight when demotion starts.
    let mut blocker = db.begin().await.unwrap();
    let blocker_pid: i32 = sqlx::query_scalar(
        "SELECT pg_backend_pid() FROM invites WHERE project_id=$1 AND digest=$2 FOR UPDATE",
    )
    .bind(project)
    .bind(security::digest(link_proof(incoming_invite)))
    .fetch_one(&mut *blocker)
    .await
    .unwrap();
    let instance = instance.clone();
    let disable_issuer = tokio::spawn(async move {
        instance
            .json(
                Method::POST,
                &format!("/api/console/administrators/{issuer_id}/access"),
                json!({"operation":"disable"}),
                "",
            )
            .await
    });
    let (disable_pid, _, query) = blocked_backend(db, blocker_pid).await;
    assert!(query.starts_with("UPDATE invites"), "{query}");
    let manager = manager.clone();
    let demote_recipient = tokio::spawn(async move {
        manager
            .json(Method::POST, "/api/project/admin/member/role", demotion, "")
            .await
    });
    let (demote_pid, wait_event, _) = blocked_backend(db, disable_pid).await;
    assert_ne!(disable_pid, demote_pid);
    assert_eq!(wait_event, "advisory");
    sqlx::query("SELECT id FROM projects WHERE id=$1 FOR UPDATE NOWAIT")
        .bind(project)
        .execute(&mut *blocker)
        .await
        .expect("demotion should wait for instance authority before locking the project");
    blocker.commit().await.unwrap();
    let (disabled, demoted) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(disable_issuer, demote_recipient)
    })
    .await
    .expect("concurrent revocations should finish");
    status(&disabled.unwrap(), StatusCode::NO_CONTENT);
    status(&demoted.unwrap(), StatusCode::NO_CONTENT);
}

async fn handoff_and_authority(
    db: &PgPool,
    app: &App,
    instance: &Browser,
    issuer: &Browser,
    member: &Browser,
    project: Uuid,
    instance_path: &str,
) -> Browser {
    const ADMIN: &str = "/api/project/admin";
    let workspace = format!("{ADMIN}/workspace");
    let anonymous = Browser {
        session: String::new(),
        ..member.clone()
    };
    let wrong_project_cookie = Browser {
        session: instance.session.clone(),
        ..member.clone()
    };
    let wrong_instance_cookie = Browser {
        session: member.session.clone(),
        delivery_session: None,
        ..instance.clone()
    };
    status(
        &wrong_project_cookie.get(&workspace, "").await,
        StatusCode::UNAUTHORIZED,
    );
    status(
        &wrong_instance_cookie.get("/api/console/projects", "").await,
        StatusCode::UNAUTHORIZED,
    );
    status(&instance.get(&workspace, "").await, StatusCode::NOT_FOUND);
    status(&member.get(instance_path, "").await, StatusCode::NOT_FOUND);
    status(&member.get(&workspace, "").await, StatusCode::FORBIDDEN);
    status(
        &instance
            .get(&format!("{instance_path}/applications"), "")
            .await,
        StatusCode::NOT_FOUND,
    );
    let detail = json(instance.get(instance_path, "").await, StatusCode::OK).await;
    assert_eq!(detail["summary"]["active_admin_count"], 0);
    assert_eq!(detail["summary"]["application_count"], 3);
    assert_eq!(detail["admins"], json!([]));
    assert!(detail.get("members").is_none());

    let legacy_admin_fields = [
        (
            "/api/console/administrators/invite".into(),
            json!({"email":"legacy@example.org","project_ids":[project]}),
        ),
        (
            format!("/api/console/administrators/{project}/access"),
            json!({"operation":"enable","project_ids":[project]}),
        ),
    ];
    for (path, body) in legacy_admin_fields {
        status(
            &instance.json(Method::POST, &path, body, "").await,
            StatusCode::UNPROCESSABLE_ENTITY,
        );
    }
    kek::initialize(db, &app.0.keys).await.unwrap();

    let bound = Uuid::new_v4();
    let request = Uuid::new_v4();
    let mut activation = json!({
        "name":"Activation transaction","host":"handoff.example.org","request_id":bound,
        "first_admin":{"email":"bad email","request_id":request},
    });
    let bind = "/api/console/projects/bind";
    assert_eq!(
        post_json(instance, bind, activation.clone(), StatusCode::BAD_REQUEST).await["error"],
        "invalid_email"
    );
    assert!(
        !sqlx::query_scalar::<_, bool>("SELECT EXISTS(SELECT FROM projects WHERE id=$1)")
            .bind(bound)
            .fetch_one(db)
            .await
            .unwrap()
    );
    activation["first_admin"]["email"] = json!("owner@example.org");
    let no_delivery = Browser {
        delivery_session: None,
        ..instance.clone()
    };
    assert_eq!(
        post_json(&no_delivery, bind, activation.clone(), StatusCode::CONFLICT).await["error"],
        "security_session_changed"
    );
    let result = post_json(instance, bind, activation.clone(), StatusCode::OK).await;
    assert_eq!(result["id"], bound.to_string());
    assert_eq!(result["first_admin_invite"]["role"], "admin");
    let replayed = post_json(instance, bind, activation, StatusCode::OK).await;
    assert!(replayed["first_admin_invite"].is_null());
    assert_eq!(
        sqlx::query_as::<_, (i64, i64)>(
            "SELECT (SELECT count(*) FROM signing_keys WHERE project_id=$1),
                (SELECT count(*) FROM invites WHERE project_id=$1 AND purpose='bootstrap')",
        )
        .bind(bound)
        .fetch_one(db)
        .await
        .unwrap(),
        (1, 1)
    );

    let bound_path = format!("/api/console/projects/{bound}");
    status(
        &instance
            .json(
                Method::POST,
                &format!("{bound_path}/domain/pause"),
                json!({}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    status(
        &instance.get(&format!("{bound_path}/audit"), "").await,
        StatusCode::OK,
    );
    status(
        &instance
            .json(
                Method::POST,
                &format!("{bound_path}/retire"),
                json!({"expected_state":"suspended"}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    let retired = json(
        instance
            .get(&format!("{bound_path}/audit/export"), "")
            .await,
        StatusCode::OK,
    )
    .await;
    assert!(
        retired["events"]
            .as_array()
            .unwrap()
            .iter()
            .any(|event| event["action"] == "domain.retired"
                && event["actor_kind"] == "instance"
                && event["actor"] == "admin@example.org")
    );

    let endpoint = format!("{instance_path}/admin-invites");
    let bootstrap = json!({"email":"manager@example.org","request_id":Uuid::new_v4()});
    let initial = post_json(instance, &endpoint, bootstrap.clone(), StatusCode::OK).await;
    assert_eq!(
        post_json(instance, &endpoint, bootstrap, StatusCode::OK).await["already_issued"],
        true
    );
    assert_eq!(
        post_json(
            instance,
            &endpoint,
            json!({"email":"other@example.org","request_id":Uuid::new_v4()}),
            StatusCode::CONFLICT
        )
        .await["error"],
        "bootstrap_invite_already_pending"
    );
    let proof = link_proof(&initial);
    assert_eq!(
        post_json(
            &anonymous,
            "/api/project/invite",
            json!({"token":proof}),
            StatusCode::OK
        )
        .await["role"],
        "admin"
    );
    let accepted = anonymous
        .json(
            Method::POST,
            "/api/project/invite/accept",
            json!({
                "token":proof,"password":ADMIN_PASSWORD,
            }),
            "",
        )
        .await;
    status(&accepted, StatusCode::NO_CONTENT);
    let manager = project_session(&anonymous, accepted).await;
    let home = json(manager.get(&workspace, "").await, StatusCode::OK).await;
    assert_eq!(home["email"], "manager@example.org");
    assert!(home["project"].get("probe").is_none());
    let manager_id = home["current_account_id"].clone();

    let delivery_status = format!("{ADMIN}/delivery-status");
    let manager_session = manager.delivery_session.unwrap();
    sqlx::query(
        "UPDATE project_sessions SET last_seen=clock_timestamp()-interval '1 day',
        authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id=$1",
    )
    .bind(manager_session)
    .execute(db)
    .await
    .unwrap();
    let clock = || {
        sqlx::query_scalar::<_, String>("SELECT last_seen::text FROM project_sessions WHERE id=$1")
            .bind(manager_session)
            .fetch_one(db)
    };
    let seen = clock().await.unwrap();
    let status_body = json(manager.get(&delivery_status, "").await, StatusCode::OK).await;
    assert_eq!(
        status_body["current_session_id"],
        manager_session.to_string()
    );
    assert_eq!(clock().await.unwrap(), seen);
    let rename = format!("{ADMIN}/rename");
    let renamed = json!({"name":"Integration renamed"});
    assert_eq!(
        post_json(&manager, &rename, renamed.clone(), StatusCode::BAD_REQUEST).await["error"],
        "recent_login_required"
    );
    status(
        &manager
            .request(
                Method::POST,
                &rename,
                Some(("application/json", renamed.to_string())),
                "",
                Some("https://elsewhere.example.org"),
                true,
            )
            .await,
        StatusCode::FORBIDDEN,
    );
    status(
        &manager
            .request(
                Method::POST,
                &rename,
                Some(("application/json", renamed.to_string())),
                "",
                Some("https://login.example.org"),
                false,
            )
            .await,
        StatusCode::FORBIDDEN,
    );
    status(
        &manager
            .json(
                Method::POST,
                "/api/project/reauthenticate",
                json!({"password":ADMIN_PASSWORD,"current_session_id":manager_session}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    status(
        &manager.json(Method::POST, &rename, renamed, "").await,
        StatusCode::NO_CONTENT,
    );
    assert_eq!(
        json(manager.get(&delivery_status, "").await, StatusCode::OK).await["current_session_id"],
        manager_session.to_string()
    );

    let invite = format!("{ADMIN}/invite");
    let target_email = PEER_EMAIL;
    let member_payload = json!({"email":target_email,"role":"member"});
    let wrong_delivery = Browser {
        delivery_session: Some(Uuid::new_v4()),
        ..manager.clone()
    };
    let missing_delivery = Browser {
        delivery_session: None,
        ..manager.clone()
    };
    for invalid in [&wrong_delivery, &missing_delivery] {
        assert_eq!(
            post_json(
                invalid,
                &invite,
                member_payload.clone(),
                StatusCode::CONFLICT
            )
            .await["error"],
            "security_session_changed"
        );
    }
    let peer_invite = post_json(&manager, &invite, member_payload.clone(), StatusCode::OK).await;
    let peer_signup = anonymous
        .json(
            Method::POST,
            "/api/project/invite/accept",
            json!({
                "token":link_proof(&peer_invite),"password":ADMIN_PASSWORD,
            }),
            "",
        )
        .await;
    status(&peer_signup, StatusCode::NO_CONTENT);
    let peer_member = project_session(&anonymous, peer_signup).await;
    status(
        &peer_member.get(&workspace, "").await,
        StatusCode::FORBIDDEN,
    );

    let replace = post_json(&manager, &invite, member_payload, StatusCode::OK).await;
    let emergency = post_json(
        instance,
        &endpoint,
        json!({
            "email":target_email,"request_id":Uuid::new_v4(),"replace_invite_id":replace["id"],
        }),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        sqlx::query_scalar::<_, String>(
            "SELECT purpose FROM invites WHERE project_id=$1 AND id=$2"
        )
        .bind(project)
        .bind(Uuid::parse_str(emergency["id"].as_str().unwrap()).unwrap())
        .fetch_one(db)
        .await
        .unwrap(),
        "emergency"
    );
    let issue_password = |issue: &Value| json!({"token":link_proof(issue),"password":ADMIN_PASSWORD,"existing":true});
    let promote = anonymous
        .json(
            Method::POST,
            "/api/project/invite/accept",
            issue_password(&emergency),
            "",
        )
        .await;
    status(&promote, StatusCode::NO_CONTENT);
    status(
        &peer_member.get("/api/project/account", "").await,
        StatusCode::UNAUTHORIZED,
    );
    let peer = project_session(&anonymous, promote).await;
    let home = json(peer.get(&workspace, "").await, StatusCode::OK).await;
    let peer_id = home["current_account_id"].clone();
    let emergency_reset = format!("{instance_path}/admin-recoveries");
    let member_id: Uuid =
        sqlx::query_scalar("SELECT id FROM project_users WHERE project_id=$1 AND email=$2")
            .bind(project)
            .bind(MEMBER)
            .fetch_one(db)
            .await
            .unwrap();
    status(
        &instance
            .json(
                Method::POST,
                &emergency_reset,
                json!({"user":member_id,"revoke_passkeys":false}),
                "",
            )
            .await,
        StatusCode::NOT_FOUND,
    );
    let recovery = post_json(
        instance,
        &emergency_reset,
        json!({"user":peer_id,"revoke_passkeys":false}),
        StatusCode::OK,
    )
    .await;
    let recovery_proof = json!({"token":link_proof(&recovery)});
    assert_eq!(
        post_json(
            &anonymous,
            "/api/project/recover",
            recovery_proof.clone(),
            StatusCode::OK
        )
        .await["email"],
        target_email
    );
    let recovered = anonymous
        .json(
            Method::POST,
            "/api/project/recover/finish",
            json!({"token":recovery_proof["token"],"password":ADMIN_PASSWORD}),
            "",
        )
        .await;
    status(&recovered, StatusCode::NO_CONTENT);
    status(&peer.get(&workspace, "").await, StatusCode::UNAUTHORIZED);
    let peer = project_session(&anonymous, recovered).await;
    let ordinary = post_json(
        &manager,
        &invite,
        json!({"email":target_email,"role":"member"}),
        StatusCode::OK,
    )
    .await;
    let ordinary_accept = anonymous
        .json(
            Method::POST,
            "/api/project/invite/accept",
            issue_password(&ordinary),
            "",
        )
        .await;
    status(&ordinary_accept, StatusCode::NO_CONTENT);
    let peer = project_session(&peer, ordinary_accept).await;
    status(&peer.get(&workspace, "").await, StatusCode::OK);

    let mut peer = disabled_project_admin_links(
        &manager,
        &peer,
        &anonymous,
        instance,
        instance_path,
        &peer_id,
        member_id,
    )
    .await;
    for (actor, endpoint) in [
        (&manager, "/api/project/admin/recover"),
        (instance, emergency_reset.as_str()),
    ] {
        peer = compromise_recovery_revokes_project_links(
            &anonymous, actor, endpoint, peer, &peer_id, member_id,
        )
        .await;
    }
    let mut links = issue_project_links(&peer, member_id).await;
    let incoming = post_json(
        issuer,
        &endpoint,
        json!({"email":target_email,"request_id":Uuid::new_v4()}),
        StatusCode::OK,
    )
    .await;
    let pending_reset = post_json(
        issuer,
        &emergency_reset,
        json!({"user":peer_id}),
        StatusCode::OK,
    )
    .await;
    let role = format!("{ADMIN}/member/role");
    let demote = |id: &Value| json!({"id":id,"role":"member","expected_role":"admin"});
    links.push((INVITE_PREVIEW, incoming.clone()));
    links.push((RECOVERY_PREVIEW, pending_reset));
    check_project_links(&anonymous, &links, StatusCode::OK).await;
    concurrent_instance_disable_and_project_demotion(
        db,
        project,
        instance,
        &manager,
        &incoming,
        demote(&peer_id),
    )
    .await;
    status(
        &issuer.get("/api/console/projects", "").await,
        StatusCode::UNAUTHORIZED,
    );
    status(&peer.get(&workspace, "").await, StatusCode::UNAUTHORIZED);
    check_project_links(&anonymous, &links, StatusCode::BAD_REQUEST).await;
    let make_admin = |id: &Value| json!({"id":id,"role":"admin","expected_role":"member"});
    assert_eq!(
        post_json(&manager, &role, demote(&manager_id), StatusCode::CONFLICT).await["error"],
        "last_project_admin"
    );
    status(
        &manager
            .json(Method::POST, &role, make_admin(&peer_id), "")
            .await,
        StatusCode::NO_CONTENT,
    );
    let peer = login_project_admin(&anonymous, target_email).await;
    // The first self-demotion succeeds. The second caller is still an administrator,
    // so its live session reaches the last-administrator check after the row unlocks.
    let (a, b) = tokio::join!(
        manager.json(Method::POST, &role, demote(&manager_id), ""),
        peer.json(Method::POST, &role, demote(&peer_id), ""),
    );
    let (stayed, demoted_id, conflict) = match (a.status(), b.status()) {
        (StatusCode::CONFLICT, StatusCode::NO_CONTENT) => (&manager, &peer_id, a),
        (StatusCode::NO_CONTENT, StatusCode::CONFLICT) => (&peer, &manager_id, b),
        statuses => panic!("unexpected concurrent self-demotion outcomes: {statuses:?}"),
    };
    assert_eq!(
        json(conflict, StatusCode::CONFLICT).await["error"],
        "last_project_admin"
    );
    status(
        &stayed
            .json(Method::POST, &role, make_admin(demoted_id), "")
            .await,
        StatusCode::NO_CONTENT,
    );
    let (manager, peer) = if demoted_id == &manager_id {
        (
            login_project_admin(&anonymous, "manager@example.org").await,
            peer,
        )
    } else {
        (manager, login_project_admin(&anonymous, target_email).await)
    };
    let (a, b) = tokio::join!(
        manager.json(Method::POST, &role, demote(&peer_id), ""),
        peer.json(Method::POST, &role, demote(&manager_id), ""),
    );
    let (winner, winner_id, loser_id) = match (a.status(), b.status()) {
        (StatusCode::NO_CONTENT, StatusCode::UNAUTHORIZED) => (manager, manager_id, peer_id),
        (StatusCode::UNAUTHORIZED, StatusCode::NO_CONTENT) => (peer, peer_id, manager_id),
        statuses => panic!("unexpected concurrent demotion outcomes: {statuses:?}"),
    };
    assert_eq!(
        post_json(&winner, &role, demote(&winner_id), StatusCode::CONFLICT).await["error"],
        "last_project_admin"
    );
    assert_eq!(
        post_json(
            &winner,
            &format!("{ADMIN}/member/status"),
            json!({"id":winner_id,"disabled":true}),
            StatusCode::CONFLICT
        )
        .await["error"],
        "cannot_disable_self"
    );
    let last: i64 = sqlx::query_scalar("SELECT count(*) FROM project_users WHERE project_id=$1 AND role='admin' AND disabled_at IS NULL")
        .bind(project).fetch_one(db).await.unwrap();
    assert_eq!(last, 1);
    let saved_role: String =
        sqlx::query_scalar("SELECT role FROM project_users WHERE project_id=$1 AND id=$2")
            .bind(project)
            .bind(Uuid::parse_str(loser_id.as_str().unwrap()).unwrap())
            .fetch_one(db)
            .await
            .unwrap();
    assert_eq!(saved_role, "member");
    winner
}
