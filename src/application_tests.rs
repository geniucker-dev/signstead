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
async fn migration_0026_locks_runtime_tables_before_prune() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    migrate_through(&db, 25).await;

    let migration = &MIGRATOR.migrations[25];
    assert_eq!(migration.version, 26);
    let (first_statement, remaining_sql) = migration.sql.split_once(';').unwrap();
    let mut upgrade = db.begin().await.unwrap();
    sqlx::query(first_statement)
        .execute(&mut *upgrade)
        .await
        .unwrap();

    let mut prune = db.acquire().await.unwrap();
    sqlx::query("SET lock_timeout = '100ms'")
        .execute(&mut *prune)
        .await
        .unwrap();
    for table in ["mcp_codes", "mcp_tokens", "mcp_refresh_families"] {
        let delete = format!("DELETE FROM {table} WHERE expires_at<=clock_timestamp()");
        let result = sqlx::query(&delete).execute(&mut *prune).await;
        let code = result
            .as_ref()
            .err()
            .and_then(sqlx::Error::as_database_error)
            .and_then(sqlx::error::DatabaseError::code);
        assert_eq!(code.as_deref(), Some("55P03"), "{delete}: {result:?}");
    }
    prune.close().await.unwrap();

    sqlx::raw_sql(remaining_sql)
        .execute(&mut *upgrade)
        .await
        .unwrap();
    upgrade.commit().await.unwrap();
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

    migrate_through(&db, 24).await;
    sqlx::query(
        "UPDATE applications a SET launch_url=$3 FROM mcp_resources r
         WHERE (a.project_id,a.id)=(r.project_id,r.application_id) AND (r.project_id,r.id)=($1,$2)",
    )
    .bind(project)
    .bind(legacy_resource)
    .bind(LEGACY_RESOURCE_LAUNCH)
    .execute(&db)
    .await
    .unwrap();
    let legacy_mcp_code = security::token();
    let legacy_mcp_transaction = security::token();
    let legacy_mcp_browser = security::token();
    let prior_mcp_secret = security::token();
    let prior_resource_secret = security::token();
    let request = json!({
        "resource": LEGACY_RESOURCE_URI, "redirect_uri": "https://legacy-api.example.org/return?escaped=%2F",
        "state":"legacy-mcp", "challenge":security::encode(&security::digest(&legacy_verifier)),
        "scopes":["legacy.read"]
    });
    for (table, id, redirect) in [
        (
            "website_redirect_uris",
            legacy_client,
            "https://legacy.example.org/Z?escaped=%2F",
        ),
        (
            "resource_client_redirect_uris",
            legacy_mcp_client,
            "https://legacy-api.example.org/Z?escaped=%2f",
        ),
    ] {
        sqlx::query(&format!("INSERT INTO {table} VALUES ($1,$2,$3)"))
            .bind(project)
            .bind(id)
            .bind(redirect)
            .execute(&db)
            .await
            .unwrap();
    }
    for (table, id, secret) in [
        ("mcp_clients", legacy_mcp_client, &prior_mcp_secret),
        ("mcp_resources", legacy_resource, &prior_resource_secret),
    ] {
        sqlx::query(&format!(
            "UPDATE {table} SET secret_revision=gen_random_uuid(),
            previous_secret_digest=$3,previous_secret_expires_at=clock_timestamp()+interval '1 hour'
            WHERE (project_id,id)=($1,$2)"
        ))
        .bind(project)
        .bind(id)
        .bind(security::digest(secret))
        .execute(&db)
        .await
        .unwrap();
    }
    sqlx::query(
        "INSERT INTO website_consents (project_id,client_id,user_id,scopes)
        VALUES ($1,$2,$3,ARRAY['openid','email'])",
    )
    .bind(project)
    .bind(legacy_client)
    .bind(member)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO access_tokens (project_id,digest,client_id,user_id,session_digest,scope)
        VALUES ($1,'legacy-website-access',$2,$3,$4,'openid email')",
    )
    .bind(project)
    .bind(legacy_client)
    .bind(member)
    .bind(&session_digest)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO mcp_requests (project_id,digest,browser_digest,client_id,request)
        VALUES ($1,$2,$3,$4,$5)",
    )
    .bind(project)
    .bind(security::digest(&legacy_mcp_transaction))
    .bind(security::digest(&legacy_mcp_browser))
    .bind(legacy_mcp_client)
    .bind(&request)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO mcp_requests (project_id,digest,browser_digest,client_id,request)
        VALUES ($1,'orphan','browser',$2,jsonb_build_object('resource','https://unknown.example.org/mcp'))")
        .bind(project).bind(legacy_mcp_client).execute(&db).await.unwrap();
    sqlx::query(
        "INSERT INTO mcp_codes (project_id,digest,grant_id,user_id,session_digest,request)
        VALUES ($1,$2,$3,$4,$5,$6)",
    )
    .bind(project)
    .bind(security::digest(&legacy_mcp_code))
    .bind(legacy_grant)
    .bind(member)
    .bind(&session_digest)
    .bind(&request)
    .execute(&db)
    .await
    .unwrap();

    migrate_through(&db, 25).await;
    let snapshot = async |table: &str, filter: &str| -> Value {
        let record = if table == "mcp_requests" {
            "to_jsonb(t)-'resource_id'"
        } else {
            "to_jsonb(t)"
        };
        sqlx::query_scalar(&format!(
            "SELECT COALESCE(jsonb_agg(record ORDER BY record),'[]')
            FROM (SELECT {record} AS record FROM {table} t {filter}) saved"
        ))
        .fetch_one(&db)
        .await
        .unwrap()
    };
    let mut preserved = Vec::new();
    for table in [
        "website_grants",
        "website_group_grants",
        "website_consents",
        "authorizations",
        "authorization_codes",
        "access_tokens",
        "mcp_requests",
        "mcp_grants",
        "mcp_codes",
        "mcp_tokens",
        "mcp_refresh_families",
        "mcp_refresh_tokens",
    ] {
        let filter = if table == "mcp_requests" {
            "WHERE digest<>'orphan'::bytea"
        } else {
            ""
        };
        preserved.push((table, snapshot(table, filter).await));
    }
    sqlx::query(
        "INSERT INTO mcp_clients (project_id,id,resource_id,name,secret_digest)
         SELECT project_id,$3,resource_id,'Conflicting client',secret_digest
         FROM mcp_clients WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(legacy_mcp_client)
    .bind(legacy_client)
    .execute(&db)
    .await
    .unwrap();
    let mut migration_connection = db.acquire().await.unwrap();
    let collision = MIGRATOR.run(&mut *migration_connection).await.unwrap_err();
    migration_connection.close().await.unwrap();
    assert!(collision.to_string().contains("OAuth client IDs collide"));
    assert!(
        sqlx::query_scalar::<_, bool>("SELECT to_regclass('oauth_clients') IS NULL")
            .fetch_one(&db)
            .await
            .unwrap()
    );
    sqlx::query("DELETE FROM mcp_clients WHERE project_id=$1 AND id=$2")
        .bind(project)
        .bind(legacy_client)
        .execute(&db)
        .await
        .unwrap();
    migrate_through(&db, 26).await;
    MIGRATOR.run(&db).await.unwrap();
    for (table, columns) in [
        ("authorization_codes", "project_id, user_id, session_digest"),
        ("access_tokens", "project_id, user_id, session_digest"),
        ("mcp_codes", "project_id, user_id, session_digest"),
        ("mcp_codes", "project_id, grant_id"),
        ("mcp_tokens", "project_id, grant_id"),
        ("mcp_requests", "project_id, client_id, resource_id"),
        ("authorizations", "expires_at"),
        ("authorization_codes", "expires_at"),
        ("access_tokens", "expires_at"),
        ("mcp_requests", "expires_at"),
        ("mcp_codes", "expires_at"),
        ("mcp_tokens", "expires_at"),
        ("project_recoveries", "expires_at"),
        ("console_recoveries", "expires_at"),
        ("project_sessions", "expires_at"),
        ("project_sessions", "last_seen"),
        ("console_sessions", "expires_at"),
        ("console_sessions", "last_seen"),
        ("passkey_ceremonies", "expires_at"),
        ("mcp_refresh_families", "expires_at"),
    ] {
        let indexes: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM pg_indexes WHERE schemaname=current_schema()
             AND tablename=$1 AND indexdef LIKE $2",
        )
        .bind(table)
        .bind(format!("% USING btree ({columns})"))
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!(indexes, 1, "{table} ({columns})");
    }
    for (table, mut before) in preserved {
        if table == "mcp_refresh_families" {
            for row in before.as_array_mut().unwrap() {
                row["oidc_scopes"] = json!([]);
            }
        }
        assert_eq!(snapshot(table, "").await, before, "{table}");
    }
    assert_eq!(
        sqlx::query_scalar::<_, Uuid>("SELECT resource_id FROM mcp_requests")
            .fetch_one(&db)
            .await
            .unwrap(),
        legacy_resource
    );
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
    let keys = kek::Keyring::test_only(key);
    let passkey_decoy_key = kek::initialize(&db, &keys).await.unwrap();
    let app = App(Arc::new(Config {
        db: db.clone(),
        rates: Mutex::default(),
        admin: ADMIN.into(),
        reserved: HashSet::from([LOGIN.into(), "reserved.example.org".into()]),
        domain_dns: None,
        keys,
        passkey_decoy_key,
        dummy_hash: String::new(),
        password_slots: Arc::new(tokio::sync::Semaphore::new(1)),
        key_slots: tokio::sync::Semaphore::new(1),
        pat_key_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        pat_signed: Mutex::new(None),
        signers: signing_keys::Signers::default(),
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
    let mut browser = Browser {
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
    let account = json(
        browser.get("/api/project/account", "").await,
        StatusCode::OK,
    )
    .await;
    browser.delivery_session = Some(
        account["current_session_id"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap(),
    );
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
    assert!(
        details["applications"]
            .as_array()
            .unwrap()
            .iter()
            .any(|application| application["oidc_enabled"] == true
                && application["id"] == legacy_client.to_string())
    );
    let legacy = listed["applications"].as_array().unwrap();
    assert_eq!(legacy.len(), 2);
    let mcp = legacy
        .iter()
        .find(|row| row["id"] == legacy_mcp_client.to_string())
        .unwrap();
    assert_eq!(mcp["oidc_enabled"], false);
    assert_eq!(
        mcp["redirect_uris"],
        json!([
            "https://legacy-api.example.org/Z?escaped=%2f",
            "https://legacy-api.example.org/return?escaped=%2F"
        ])
    );
    assert_eq!(
        mcp["resource_grants"][0]["resource_id"],
        legacy_resource.to_string()
    );
    assert_eq!(mcp["resource_grants"][0]["scopes"], json!(["legacy.read"]));
    assert_eq!(mcp["resource_grants"][0]["allow_offline"], true);
    assert!(mcp["previous_secret_expires_at"].is_string());
    let oidc = legacy
        .iter()
        .find(|row| row["id"] == legacy_client.to_string())
        .unwrap();
    assert_eq!(oidc["allow_no_pkce"], true);
    assert_eq!(oidc["consent_mode"], "implicit");
    assert_eq!(
        oidc["redirect_uris"],
        json!([
            "https://legacy.example.org/Z?escaped=%2F",
            "https://legacy.example.org/return?escaped=%2f"
        ])
    );
    assert_eq!(oidc["launch_url"], "https://legacy.example.org/login");
    assert!(oidc["previous_secret_expires_at"].is_string());
    let legacy_resources = details["resources"].as_array().unwrap();
    assert_eq!(legacy_resources[0]["id"], legacy_resource.to_string());
    assert_eq!(legacy_resources[0]["launch_url"], LEGACY_RESOURCE_LAUNCH);
    assert_eq!(legacy_resources[1]["id"], disabled_resource.to_string());
    assert_eq!(legacy_resources[1]["enabled"], false);
    let resource_path = format!("{base}/resources/{legacy_resource}");
    let resource = json(manager.get(&resource_path, "").await, StatusCode::OK).await;
    assert_eq!(resource["launch_url"], LEGACY_RESOURCE_LAUNCH);
    let account = json(
        browser.get("/api/project/account", "").await,
        StatusCode::OK,
    )
    .await;
    let apps_with_legacy_id: Vec<_> = account["apps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|app| app["id"] == legacy_resource.to_string())
        .collect();
    assert_eq!(apps_with_legacy_id.len(), 2);
    assert!(
        apps_with_legacy_id.iter().any(|app| {
            app["kind"] == "resource" && app["launch_url"] == LEGACY_RESOURCE_LAUNCH
        })
    );
    let pending_mcp = (
        legacy_mcp_transaction.clone(),
        format!("; __Host-signstead-mcp-{legacy_mcp_transaction}={legacy_mcp_browser}"),
    );
    let context = json(
        mcp_consent_context(&browser, &pending_mcp).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(context["status"], "consent");
    let denied = browser
        .json(
            Method::POST,
            "/api/project/mcp/consent",
            json!({
                "transaction":pending_mcp.0,"review":context["review"],"allow":false,
            }),
            &pending_mcp.1,
        )
        .await;
    status(&denied, StatusCode::OK);
    let code_result = browser
        .basic_form(
            "/oauth/token",
            legacy_mcp_client,
            &prior_mcp_secret,
            &[
                ("grant_type", "authorization_code"),
                ("resource", LEGACY_RESOURCE_URI),
                ("code", &legacy_mcp_code),
                (
                    "redirect_uri",
                    "https://legacy-api.example.org/return?escaped=%2F",
                ),
                ("code_verifier", &legacy_verifier),
            ],
        )
        .await;
    assert_eq!(
        json(code_result, StatusCode::OK).await["scope"],
        "legacy.read"
    );
    let previous_result = browser
        .basic_form(
            "/oauth/introspect",
            legacy_resource,
            &prior_resource_secret,
            &[("token", &legacy_access)],
        )
        .await;
    assert_eq!(json(previous_result, StatusCode::OK).await["active"], true);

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

    status(
        &browser
            .json(
                Method::POST,
                "/api/project/authorization/disconnect",
                json!({
                    "id":legacy_client,"account_id":member
                }),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    let invalid = json(manager.json(Method::POST, &apps, json!({
        "oidc_enabled":true,"name":"localhost","client_type":"native_public","redirect_uris":["http://localhost/callback"]
    }), "").await, StatusCode::BAD_REQUEST).await;
    assert_eq!(invalid["error"], "loopback_ip_literal_required");
    let created = json(
        manager
            .json(
                Method::POST,
                &apps,
                json!({
                    "oidc_enabled":true,"name":"Native website","client_type":"native_public",
                    "redirect_uris":["http://127.0.0.1:1100/return?data=%2f", WEBSITE_URI],
                    "launch_url":"https://portal.example.org/open",
                }),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    assert!(created.get("secret").is_none());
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
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::PRAGMA], "no-cache");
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
    let resources = format!("{base}/resources");
    let service = json(
        manager
            .json(
                Method::POST,
                &resources,
                json!({
                    "name":"Resource","uri":MCP_URI,"scopes":[read_scope, write_scope]
                }),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let resource = &service["id"];
    let service_path = format!("{resources}/{}", resource.as_str().unwrap());
    let allow_scope =
        async |scope| {
            let result = manager.json(Method::POST, &format!("{base}/mcp/access"), json!({
            "resource":resource,"scope":scope,"kind":"member","subject":member,"allow":true,
        }), "").await;
            status(&result, StatusCode::NO_CONTENT);
        };
    allow_scope("docs:read").await;
    allow_scope("docs:write").await;
    let tool = json(manager.json(Method::POST, &apps, json!({
        "oidc_enabled":false,"name":"CLI","client_type":"native_public","redirect_uris":["http://[::1]/callback"],
        "resource_grants":[{"resource_id":resource,"allow_offline":true,"scopes":["docs:read","docs:write"]}]
    }), "").await, StatusCode::OK).await;
    assert!(tool.get("secret").is_none());
    let client = tool["id"].as_str().unwrap();
    let client_path = format!("{apps}/{client}");
    let callback = "http://[::1]:31372/callback";
    let revision = application_revision(&manager, &client_path).await;
    let update_client = manager
        .json(
            Method::PATCH,
            &client_path,
            json!({
                "revision":revision,"redirect_uris":["http://[::1]/callback"],"name":"Updated CLI",
            }),
            "",
        )
        .await;
    status(&update_client, StatusCode::OK);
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

    let sibling_callback = "https://sibling.example.org/cb";
    let sibling = json(manager.json(Method::POST, &apps, json!({
        "oidc_enabled":false,"name":"Sibling","client_type":"confidential_web","redirect_uris":[sibling_callback],
        "resource_grants":[{"resource_id":resource,"scopes":["docs:read","docs:write"]}]
    }), "").await, StatusCode::OK).await;
    let sibling = sibling["id"].as_str().unwrap();
    assert_eq!(
        application_revision(&manager, &service_path).await,
        service["revision"]
    );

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
            let revision = application_revision(&manager, &client_path).await;
            status(&manager.json(Method::PATCH, &client_path, json!({
                "revision":revision,"resource_grants":[{"resource_id":resource,"allow_offline":true,"scopes":["docs:read"]}]
            }), "").await, StatusCode::OK);
        }
        let revision = application_revision(&manager, &client_path).await;
        status(&manager.json(Method::PATCH, &client_path, json!({
            "revision":revision,"resource_grants":[{"resource_id":resource,"allow_offline":true,"scopes":["docs:read","docs:write"]}]
        }), "").await, StatusCode::OK);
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
    let revision = application_revision(&manager, &client_path).await;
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
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM oauth_clients WHERE project_id=$1")
            .bind(project)
            .fetch_one(&db)
            .await
            .unwrap(),
        3
    );

    drop_test_schema(control, db, schema).await;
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

#[tokio::test]
async fn member_disconnects_require_the_current_delivery_session() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
    let (website, resource) = create_revealable_pair(&browser).await;
    let website: Uuid = website["id"].as_str().unwrap().parse().unwrap();
    let resource: Uuid = resource["id"].as_str().unwrap().parse().unwrap();
    let client = post_json(
        &browser,
        "/api/project/admin/applications",
        json!({
            "name":"Resource client", "oidc_enabled":false, "redirect_uris":[WEBSITE_URI],
            "resource_grants":[{"resource_id":resource,"scopes":["data.read"],"allow_offline":false}]
        }),
        StatusCode::OK,
    )
    .await;
    let client: Uuid = client["id"].as_str().unwrap().parse().unwrap();
    let grant: Uuid = sqlx::query_scalar(
        "INSERT INTO mcp_grants (project_id,id,user_id,client_id,resource_id,scopes)
         VALUES ($1,gen_random_uuid(),$2,$3,$4,ARRAY['data.read']) RETURNING id",
    )
    .bind(project)
    .bind(member)
    .bind(client)
    .bind(resource)
    .fetch_one(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO website_consents (project_id,client_id,user_id,scopes)
         VALUES ($1,$2,$3,ARRAY['openid'])",
    )
    .bind(project)
    .bind(website)
    .bind(member)
    .execute(&db)
    .await
    .unwrap();

    let proof = security::token();
    let mut fresh = browser.clone();
    fresh.session = format!("{}={proof}", project::COOKIE);
    fresh.delivery_session = Some(
        sqlx::query_scalar(
            "INSERT INTO project_sessions (project_id,user_id,digest)
             VALUES ($1,$2,$3) RETURNING id",
        )
        .bind(project)
        .bind(member)
        .bind(security::digest(&proof))
        .fetch_one(&db)
        .await
        .unwrap(),
    );
    assert_ne!(fresh.delivery_session, browser.delivery_session);
    let mut stale = fresh.clone();
    stale.delivery_session = browser.delivery_session;
    let endpoints = [
        ("/api/project/mcp/connections", grant),
        ("/api/project/authorization/disconnect", website),
    ];
    for (endpoint, id) in endpoints {
        let payload = json!({"id":id,"account_id":member});
        assert_eq!(
            post_json(&stale, endpoint, payload, StatusCode::CONFLICT).await["error"],
            "security_session_changed"
        );
    }

    let account = json(fresh.get("/api/project/account", "").await, StatusCode::OK).await;
    let connections = account["connections"].as_array().unwrap();
    assert_eq!(connections.len(), 2);
    for (endpoint, id) in endpoints {
        assert!(
            connections
                .iter()
                .any(|connection| connection["id"] == id.to_string())
        );
        status(
            &fresh
                .json(
                    Method::POST,
                    endpoint,
                    json!({"id":id,"account_id":member}),
                    "",
                )
                .await,
            StatusCode::NO_CONTENT,
        );
    }
    drop_test_schema(control, db, schema).await;
}

fn unattested_registration(options: &Value, id: Uuid, aaguid: Uuid, transports: &[&str]) -> Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde_cbor_2::Value as Cbor;
    use sha2::{Digest, Sha256};

    // ES256 COSE key using the standard P-256 generator point.
    let key = Cbor::Map(
        [
            (Cbor::Integer(1), Cbor::Integer(2)),
            (Cbor::Integer(3), Cbor::Integer(-7)),
            (Cbor::Integer(-1), Cbor::Integer(1)),
            (
                Cbor::Integer(-2),
                Cbor::Bytes(
                    STANDARD
                        .decode("axfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY=")
                        .unwrap(),
                ),
            ),
            (
                Cbor::Integer(-3),
                Cbor::Bytes(
                    STANDARD
                        .decode("T+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=")
                        .unwrap(),
                ),
            ),
        ]
        .into(),
    );
    let mut data = Sha256::digest(LOGIN).to_vec();
    data.extend_from_slice(&[0x45, 0, 0, 0, 0]); // AT, UV, UP and zero sign count.
    data.extend_from_slice(aaguid.as_bytes());
    data.extend_from_slice(&16_u16.to_be_bytes());
    data.extend_from_slice(id.as_bytes());
    data.extend(serde_cbor_2::to_vec(&key).unwrap());
    let object = Cbor::Map(
        [
            (Cbor::Text("authData".into()), Cbor::Bytes(data)),
            (Cbor::Text("fmt".into()), Cbor::Text("none".into())),
            (Cbor::Text("attStmt".into()), Cbor::Map(Default::default())),
        ]
        .into(),
    );
    let client_data = json!({
        "type":"webauthn.create",
        "origin":format!("https://{LOGIN}"),
        "challenge":options["challenge"],
    });
    json!({
        "id":URL_SAFE_NO_PAD.encode(id.as_bytes()),
        "rawId":URL_SAFE_NO_PAD.encode(id.as_bytes()),
        "type":"public-key",
        "response":{
            "attestationObject":URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&object).unwrap()),
            "clientDataJSON":URL_SAFE_NO_PAD.encode(client_data.to_string()),
            "transports":transports,
        },
    })
}

#[tokio::test]
async fn project_passkey_reads_and_starts_share_the_project_lock() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, user) = oauth_test_project(&db).await;
    let mut reader = db.begin().await.unwrap();
    sqlx::query("SELECT id FROM projects WHERE id=$1 FOR SHARE")
        .bind(project)
        .execute(&mut *reader)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        status(
            &browser.get("/api/project/passkeys", "").await,
            StatusCode::OK,
        );
        for (path, body) in [
            (
                "/api/project/passkeys/register/start",
                json!({
                    "account_id":user,"current_session_id":browser.delivery_session.unwrap()
                }),
            ),
            ("/api/project/passkeys/assert/start", json!({})),
        ] {
            let response = browser.json(Method::POST, path, body, "").await;
            status(&response, StatusCode::OK);
        }
    })
    .await
    .expect("project passkey reads and starts should complete under a share lock");
    reader.commit().await.unwrap();
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn aborted_password_request_keeps_argon2_slot_until_worker_exits() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let app = oauth_test_app(&db).await;
    let (started, running) = tokio::sync::oneshot::channel();
    let (resume, gate) = tokio::sync::oneshot::channel();
    *security::PASSWORD_WORKER_GATE.lock().unwrap() = Some((started, gate));
    let pending = tokio::spawn({
        let app = app.clone();
        async move { new_password(&app, security::GATED_TEST_PASSWORD.into()).await }
    });
    tokio::time::timeout(Duration::from_secs(5), running)
        .await
        .unwrap()
        .unwrap();
    pending.abort();
    assert!(pending.await.unwrap_err().is_cancelled());

    let error = password(&app, "another password".into(), None)
        .await
        .unwrap_err();
    assert_eq!(
        (error.0, error.1),
        (StatusCode::TOO_MANY_REQUESTS, "try_again_later")
    );
    resume.send(()).unwrap();
    let permit = tokio::time::timeout(
        Duration::from_secs(5),
        Arc::clone(&app.0.password_slots).acquire_owned(),
    )
    .await
    .expect("the slot should be released after Argon2 finishes")
    .unwrap();
    drop(permit);
    new_password(&app, "another password".into()).await.unwrap();
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn passkey_registration_assigns_unique_defaults_and_consumes_invalid_names() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, user) = oauth_test_project(&db).await;
    let context = json!({"account_id":user,"current_session_id":browser.delivery_session.unwrap()});
    let registration = |name: Option<&str>, aaguid, transports: &'static [&str]| {
        let mut input = context.clone();
        let name = name.map(str::to_owned);
        let browser = &browser;
        async move {
            let start = json(
                browser
                    .json(
                        Method::POST,
                        "/api/project/passkeys/register/start",
                        input.clone(),
                        "",
                    )
                    .await,
                StatusCode::OK,
            )
            .await;
            input["id"] = start["id"].clone();
            input["credential"] =
                unattested_registration(&start["publicKey"], Uuid::new_v4(), aaguid, transports);
            if let Some(name) = name {
                input["name"] = json!(name);
            }
            input
        }
    };
    let finish = |input| {
        browser.json(
            Method::POST,
            "/api/project/passkeys/register/finish",
            input,
            "",
        )
    };
    let apple = uuid::uuid!("fbfc3007-154e-4ecc-8c0b-6e020557d7bd");
    let first = registration(None, apple, &["usb"]).await;
    let second = registration(Some("   "), apple, &["usb"]).await;
    let (first, second) = tokio::join!(finish(first), finish(second));
    assert_eq!(first.status(), StatusCode::NO_CONTENT);
    assert_eq!(second.status(), StatusCode::NO_CONTENT);
    let third = registration(None, apple, &[]).await;
    assert_eq!(finish(third).await.status(), StatusCode::NO_CONTENT);
    let custom = registration(Some(" Work laptop "), apple, &[]).await;
    assert_eq!(finish(custom).await.status(), StatusCode::NO_CONTENT);
    for invalid in [
        &"x".repeat(101),
        &" ".repeat(101),
        &format!("{} ", "x".repeat(100)),
        "Work\tkey",
        "\t",
        "Work\n",
    ] {
        let mut input = registration(Some(invalid), Uuid::nil(), &[]).await;
        assert_eq!(
            json(finish(input.clone()).await, StatusCode::BAD_REQUEST).await["error"],
            "invalid_name"
        );
        input["name"] = json!("Valid name");
        assert_eq!(
            json(finish(input).await, StatusCode::BAD_REQUEST).await["error"],
            "passkey_invalid"
        );
    }
    let keys: Vec<(Uuid, String)> = sqlx::query_as(
        "SELECT id,name FROM passkeys WHERE scope=$1 AND rp=$2 AND user_id=$3 ORDER BY name COLLATE \"C\"",
    )
    .bind(project)
    .bind(LOGIN)
    .bind(user)
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        keys.iter()
            .map(|(_, name)| name.as_str())
            .collect::<Vec<_>>(),
        [
            "Apple Passwords",
            "Apple Passwords 2",
            "Apple Passwords 3",
            "Work laptop"
        ]
    );
    let mut rename = context;
    rename["id"] = json!(keys[2].0);
    rename["name"] = json!("   ");
    let change = "/api/project/passkeys/change";
    assert_eq!(
        json(
            browser.json(Method::POST, change, rename.clone(), "").await,
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid_name"
    );
    rename["name"] = json!(" Spares ");
    assert_eq!(
        browser
            .json(Method::POST, change, rename, "")
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    let renamed: String = sqlx::query_scalar("SELECT name FROM passkeys WHERE id=$1")
        .bind(keys[2].0)
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(renamed, "Spares");
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn shared_client_keeps_resource_permissions_and_credentials_isolated() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    const A: &str = "https://a.example.org/mcp";
    const B: &str = "https://b.example.org/mcp";
    let (browser, _, member) = oauth_test_project(&db).await;
    let resources = "/api/project/admin/resources";
    let applications = "/api/project/admin/applications";
    let access = "/api/project/admin/mcp/access";
    let consent = "/api/project/mcp/consent";
    let create_resource = async |name, uri| {
        json(browser.json(Method::POST, resources, json!({
            "name":name,"uri":uri,"scopes":[{"scope":"data.read","description":"Read data"}]
        }), "").await, StatusCode::OK).await
    };
    let a = create_resource("Resource A", A).await;
    let b = create_resource("Resource B", B).await;
    let grant = |resource: &Value, allow_offline| {
        json!({
            "resource_id":resource["id"],"scopes":["data.read"],"allow_offline":allow_offline
        })
    };
    let change_access = async |resource: &Value, allow| {
        status(&browser.json(Method::POST, access, json!({
            "resource":resource["id"],"scope":"data.read","kind":"member","subject":member,"allow":allow
        }), "").await, StatusCode::NO_CONTENT);
    };
    change_access(&a, true).await;
    let client = json(browser.json(Method::POST, applications, json!({
        "name":"Shared MCP client","oidc_enabled":false,"token_auth_method":"client_secret_post",
        "redirect_uris":[WEBSITE_URI],"resource_grants":[grant(&a,true),grant(&b,true)]
    }), "").await, StatusCode::OK).await;
    let client_id = client["id"].as_str().unwrap();
    let client_secret = &reveal_written_secret(&browser, &client, "mcp-client").await;
    assert_eq!(client["id"], client["credential_id"]);
    assert_eq!(client["token_endpoint_auth_method"], "client_secret_post");
    let application = format!("{applications}/{client_id}");
    let verifier = security::token();
    let request = |uri| {
        authorization_path(
            client_id,
            WEBSITE_URI,
            &verifier,
            "",
            "data.read offline_access",
            uri,
        )
    };
    for uri in [None, Some("https://missing.example.org/mcp")] {
        let response = browser.get(&request(uri), "").await;
        assert_eq!(param(&location(&response), "error"), "invalid_target");
    }
    let duplicated = format!("{}&{}", request(Some(A)), query(&[("resource", B)]));
    assert_eq!(
        param(&location(&browser.get(&duplicated, "").await), "error"),
        "invalid_request"
    );

    let authorize = async |uri| pending(&browser.get(&request(Some(uri)), "").await);
    let decide = async |transaction: &(String, String), context: &Value| {
        let decision = json(browser.json(Method::POST, consent, json!({
            "transaction":transaction.0,"review":context["review"],"allow":true,"offline":true
        }), &transaction.1).await, StatusCode::OK).await;
        Url::parse(decision["location"].as_str().unwrap()).unwrap()
    };
    let exchange = async |code: &str, uri| {
        browser
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", client_id),
                    ("client_secret", client_secret),
                    ("code", code),
                    ("redirect_uri", WEBSITE_URI),
                    ("code_verifier", &verifier),
                    ("resource", uri),
                ],
            )
            .await
    };
    let refresh = async |token: &str, uri| {
        browser
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", client_id),
                    ("client_secret", client_secret),
                    ("refresh_token", token),
                    ("resource", uri),
                ],
            )
            .await
    };
    let inspect = async |resource: &Value, tokens: &Value| {
        json(
            browser
                .basic_form(
                    "/oauth/introspect",
                    resource["id"].as_str().unwrap().parse().unwrap(),
                    &reveal_written_secret(&browser, resource, "mcp-resource").await,
                    &[("token", tokens["access_token"].as_str().unwrap())],
                )
                .await,
            StatusCode::OK,
        )
        .await
    };
    let denied = authorize(B).await;
    let denied_context = json(mcp_consent_context(&browser, &denied).await, StatusCode::OK).await;
    assert_eq!(denied_context["status"], "unavailable");
    assert_eq!(
        param(&decide(&denied, &denied_context).await, "error"),
        "access_denied"
    );

    let approve = async |uri| {
        let transaction = authorize(uri).await;
        let context = json(
            mcp_consent_context(&browser, &transaction).await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(context["status"], "consent");
        param(&decide(&transaction, &context).await, "code")
    };
    let code_a = approve(A).await;
    assert_eq!(
        json(exchange(&code_a, B).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    let tokens_a = json(exchange(&code_a, A).await, StatusCode::OK).await;
    assert_eq!(inspect(&a, &tokens_a).await["aud"], A);
    assert_eq!(inspect(&b, &tokens_a).await, json!({"active":false}));
    let renewal_a = tokens_a["refresh_token"].as_str().unwrap();
    assert_eq!(
        json(refresh(renewal_a, B).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );

    change_access(&b, true).await;
    let code_b = approve(B).await;
    assert_eq!(
        json(exchange(&code_b, A).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    let tokens_b = json(exchange(&code_b, B).await, StatusCode::OK).await;
    assert_eq!(inspect(&b, &tokens_b).await["aud"], B);
    assert_eq!(inspect(&a, &tokens_b).await, json!({"active":false}));
    let renewal_b = tokens_b["refresh_token"].as_str().unwrap();
    let patch = async |grants| {
        let revision = application_revision(&browser, &application).await;
        json(
            browser
                .json(
                    Method::PATCH,
                    &application,
                    json!({
                        "revision":revision,"resource_grants":grants
                    }),
                    "",
                )
                .await,
            StatusCode::OK,
        )
        .await
    };
    patch([grant(&a, true), grant(&b, false)].to_vec()).await;
    assert_eq!(
        json(refresh(renewal_b, B).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    assert_eq!(inspect(&b, &tokens_b).await["active"], true);
    assert_eq!(inspect(&a, &tokens_a).await["active"], true);
    let before = application_revision(&browser, &application).await;
    let offline_path = "/api/project/admin/mcp/offline";
    let policy = json!({"id":client_id,"resource_id":b["id"],"allowed":true});
    status(
        &browser
            .json(Method::POST, offline_path, policy.clone(), "")
            .await,
        StatusCode::NO_CONTENT,
    );
    let after = application_revision(&browser, &application).await;
    assert_ne!(before, after);
    status(
        &browser.json(Method::POST, offline_path, policy, "").await,
        StatusCode::NO_CONTENT,
    );
    assert_eq!(application_revision(&browser, &application).await, after);
    let target = format!("{client_id}/{}", b["id"].as_str().unwrap());
    for endpoint in ["audit", "audit/export"] {
        for action in ["mcp.offline_allowed", "mcp.offline_disabled"] {
            let response = json(
                browser
                    .get(
                        &format!("/api/project/admin/{endpoint}?action={action}"),
                        "",
                    )
                    .await,
                StatusCode::OK,
            )
            .await;
            let events = response["events"].as_array().unwrap();
            assert_eq!(events.len(), 1);
            let event = &events[0];
            assert_eq!(event["action"], action);
            assert_eq!(event["target"], target);
            let serialized = event.to_string();
            for private_value in [
                client_secret,
                &reveal_written_secret(&browser, &b, "mcp-resource").await,
                renewal_b,
                B,
                "data.read",
            ] {
                assert!(!serialized.contains(private_value));
            }
        }
    }

    change_access(&b, false).await;
    assert_eq!(inspect(&b, &tokens_b).await, json!({"active":false}));
    assert_eq!(inspect(&a, &tokens_a).await["active"], true);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mcp_grants")
            .fetch_one(&db)
            .await
            .unwrap(),
        1
    );
    let a_pending = authorize(A).await;
    let b_pending = pending(
        &browser
            .get(
                &authorization_path(client_id, WEBSITE_URI, &verifier, "", "data.read", Some(B)),
                "",
            )
            .await,
    );
    patch(vec![grant(&a, true)]).await;
    assert_eq!(
        json(
            mcp_consent_context(&browser, &a_pending).await,
            StatusCode::OK
        )
        .await["status"],
        "consent"
    );
    assert_eq!(
        json(
            mcp_consent_context(&browser, &b_pending).await,
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid_authorization"
    );
    assert_eq!(
        json(refresh(renewal_a, B).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_target"
    );
    let refreshed = json(refresh(renewal_a, A).await, StatusCode::OK).await;
    assert_eq!(inspect(&a, &refreshed).await["active"], true);
    let resource_a = format!("{resources}/{}", a["id"].as_str().unwrap());
    status(
        &browser
            .json(
                Method::DELETE,
                &resource_a,
                json!({"revision":a["revision"]}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    let retained = json(browser.get(&application, "").await, StatusCode::OK).await;
    assert_eq!(retained["resource_grants"], json!([]));
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mcp_grants")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn resource_changes_invalidate_only_affected_client_revisions() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, _, _) = oauth_test_project(&db).await;
    let resources = "/api/project/admin/resources";
    let applications = "/api/project/admin/applications";
    let read = json!({"scope":"data.read","description":"Read data"});
    let write = json!({"scope":"data.write","description":"Write data"});
    let resource_payload = json!({"name":"API","uri":MCP_URI,"scopes":[read,write]});
    let resource = post_json(&browser, resources, resource_payload, StatusCode::OK).await;
    let resource_path = format!("{resources}/{}", resource["id"].as_str().unwrap());
    assert_eq!(
        json(browser.get(&resource_path, "").await, StatusCode::OK).await["launch_url"],
        Value::Null
    );
    let mut second_resource = json!({
        "name":"API with a shortcut","uri":"https://other.example.org/mcp","scopes":[read],
        "launch_url":"http://other.example.org/open"
    });
    post_json(
        &browser,
        resources,
        second_resource.clone(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    second_resource["launch_url"] = json!(LEGACY_RESOURCE_LAUNCH);
    let registered = post_json(&browser, resources, second_resource, StatusCode::OK).await;
    let listed = json(browser.get(resources, "").await, StatusCode::OK).await;
    assert!(listed["resources"].as_array().unwrap().iter().any(|entry| {
        entry["id"] == registered["id"] && entry["launch_url"] == LEGACY_RESOURCE_LAUNCH
    }));

    let client = async |name, scope: Option<&str>| {
        let grants = scope.map(|scope| json!({"resource_id":resource["id"],"scopes":[scope]}));
        let client = post_json(
            &browser,
            applications,
            json!({
                "name":name, "oidc_enabled":true, "redirect_uris":[WEBSITE_URI],
                "resource_grants":grants.into_iter().collect::<Vec<_>>()
            }),
            StatusCode::OK,
        )
        .await;
        let path = format!("{applications}/{}", client["id"].as_str().unwrap());
        let revision = application_revision(&browser, &path).await;
        (path, revision)
    };
    let (writer, writer_revision) = client("Writer", Some("data.write")).await;
    let (reader, reader_revision) = client("Reader", Some("data.read")).await;
    let (website, website_revision) = client("Website", None).await;
    let patch_resource = async |fields: Value| {
        let mut body = fields;
        body["revision"] = application_revision(&browser, &resource_path).await;
        json(
            browser.json(Method::PATCH, &resource_path, body, "").await,
            StatusCode::OK,
        )
        .await
    };
    patch_resource(json!({"scopes":[read],"launch_url":LEGACY_RESOURCE_LAUNCH})).await;
    assert_eq!(
        application_revision(&browser, &reader).await,
        reader_revision
    );
    assert_eq!(
        application_revision(&browser, &website).await,
        website_revision
    );
    patch_resource(json!({"scopes":[read,write]})).await;
    assert_eq!(
        json(browser.get(&resource_path, "").await, StatusCode::OK).await["launch_url"],
        LEGACY_RESOURCE_LAUNCH
    );
    for empty in [json!(""), Value::Null] {
        patch_resource(json!({"launch_url":empty})).await;
        assert_eq!(
            json(browser.get(&resource_path, "").await, StatusCode::OK).await["launch_url"],
            Value::Null
        );
        patch_resource(json!({"launch_url":LEGACY_RESOURCE_LAUNCH})).await;
    }

    let stale_write = browser.json(Method::PATCH, &writer, json!({
        "revision":writer_revision,"resource_grants":[{"resource_id":resource["id"],"scopes":["data.write"]}]
    }), "").await;
    assert_eq!(
        json(stale_write, StatusCode::CONFLICT).await["error"],
        "application_changed"
    );
    let rename = async |path: &str, revision: &Value| {
        browser
            .json(
                Method::PATCH,
                path,
                json!({"revision":revision,"name":"Renamed client"}),
                "",
            )
            .await
    };
    status(&rename(&reader, &reader_revision).await, StatusCode::OK);
    let reader_revision = application_revision(&browser, &reader).await;
    let writer_revision = application_revision(&browser, &writer).await;
    let revision = application_revision(&browser, &resource_path).await;
    status(
        &browser
            .json(
                Method::DELETE,
                &resource_path,
                json!({"revision":revision}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
    for (path, revision) in [(&reader, &reader_revision), (&writer, &writer_revision)] {
        assert_eq!(
            json(rename(path, revision).await, StatusCode::CONFLICT).await["error"],
            "application_changed"
        );
    }
    assert_eq!(
        application_revision(&browser, &website).await,
        website_revision
    );
    status(&rename(&website, &website_revision).await, StatusCode::OK);
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn dual_use_client_keeps_oidc_and_resource_credentials_isolated() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
    let kid = Uuid::new_v4();
    let (envelope, jwk) = security::signing_key(&[19; 32], 1, project, kid)
        .await
        .unwrap();
    sqlx::query("INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk) VALUES ($1,$2,1,$3,$4)")
        .bind(project).bind(kid).bind(envelope).bind(jwk).execute(&db).await.unwrap();
    const A: &str = "https://dual-a.example.org/mcp";
    const B: &str = "https://dual-b.example.org/mcp";
    let create_resource = async |name, uri| {
        let resource = post_json(
            &browser,
            "/api/project/admin/resources",
            json!({
                "name":name,"uri":uri,"scopes":[{"scope":"data.read","description":"Read data"}]
            }),
            StatusCode::OK,
        )
        .await;
        status(&browser.json(Method::POST, "/api/project/admin/mcp/access", json!({
            "resource":resource["id"],"scope":"data.read","kind":"member","subject":member,"allow":true
        }), "").await, StatusCode::NO_CONTENT);
        resource
    };
    let a = create_resource("Dual-use A", A).await;
    let b = create_resource("Dual-use B", B).await;
    let grant = |resource: &Value| json!({"resource_id":resource["id"],"scopes":["data.read"],"allow_offline":true});
    let client = post_json(&browser, "/api/project/admin/applications", json!({
        "name":"Dual-use client","oidc_enabled":true,"token_auth_method":"client_secret_post","allow_no_pkce":true,
        "redirect_uris":[WEBSITE_URI],"resource_grants":[grant(&a),grant(&b)]
    }), StatusCode::OK).await;
    let id = client["id"].as_str().unwrap();
    let secret = &reveal_written_secret(&browser, &client, "website").await;
    status(
        &browser
            .json(
                Method::POST,
                "/api/project/admin/grant",
                json!({
                    "client_id":id,"user_id":member,"allow":true
                }),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );

    let verifier = security::token();
    let authorize = |scope, pkce: Option<&str>, resource: Option<&str>| {
        let mut fields = vec![
            ("client_id", id),
            ("redirect_uri", WEBSITE_URI),
            ("response_type", "code"),
            ("scope", scope),
            ("state", "dual-use"),
        ];
        let challenge = security::encode(&security::digest(&verifier));
        if let Some(method) = pkce {
            fields.extend([
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", method),
            ]);
        }
        if let Some(resource) = resource {
            fields.push(("resource", resource));
        }
        format!("/oauth/authorize?{}", query(&fields))
    };
    let oidc = browser
        .get(&authorize("openid email", None, None), "")
        .await;
    let oidc_code = param(&location(&oidc), "code");
    for resource in [A, B] {
        for pkce in [None, Some("plain")] {
            let response = browser
                .get(
                    &authorize("data.read offline_access", pkce, Some(resource)),
                    "",
                )
                .await;
            assert_eq!(param(&location(&response), "error"), "invalid_request");
        }
    }
    let approve = async |resource| {
        let transaction = pending(
            &browser
                .get(
                    &authorize(
                        "openid email data.read offline_access",
                        Some("S256"),
                        Some(resource),
                    ),
                    "",
                )
                .await,
        );
        let context = json(
            mcp_consent_context(&browser, &transaction).await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(context["status"], "consent");
        assert_eq!(context["oidc_scopes"], json!(["openid", "email"]));
        let decision = json(browser.json(Method::POST, "/api/project/mcp/consent", json!({
            "transaction":transaction.0,"review":context["review"],"allow":true,"offline":true
        }), &transaction.1).await, StatusCode::OK).await;
        param(
            &Url::parse(decision["location"].as_str().unwrap()).unwrap(),
            "code",
        )
    };
    let exchange = async |code: &str, resource: Option<&str>, pkce| {
        let mut fields = vec![
            ("grant_type", "authorization_code"),
            ("client_id", id),
            ("client_secret", secret),
            ("code", code),
            ("redirect_uri", WEBSITE_URI),
        ];
        if pkce {
            fields.push(("code_verifier", &verifier));
        }
        if let Some(uri) = resource {
            fields.push(("resource", uri));
        }
        browser.form("/oauth/token", &fields).await
    };
    let code_a = approve(A).await;
    let code_b = approve(B).await;
    assert_eq!(
        json(
            exchange(&oidc_code, Some(A), true).await,
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid_grant"
    );
    let oidc_tokens = json(exchange(&oidc_code, None, false).await, StatusCode::OK).await;
    let a_tokens = mcp::CREDENTIAL_TARGET_LOOKUPS
        .scope(std::cell::Cell::new(0), async {
            let result = json(exchange(&code_a, None, true).await, StatusCode::OK).await;
            assert_eq!(mcp::CREDENTIAL_TARGET_LOOKUPS.with(std::cell::Cell::get), 1);
            result
        })
        .await;
    let b_tokens = json(exchange(&code_b, Some(B), true).await, StatusCode::OK).await;
    assert!(a_tokens["id_token"].is_string());
    assert!(b_tokens["id_token"].is_string());
    for kind in ["applications", "resources"] {
        let path = format!("/api/project/admin/{kind}");
        let listed = json(browser.get(&path, "").await, StatusCode::OK).await;
        for entry in listed[kind].as_array().unwrap() {
            let detail = format!("{path}/{}", entry["id"].as_str().unwrap());
            assert_eq!(
                json(browser.get(&detail, "").await, StatusCode::OK).await,
                *entry
            );
        }
        status(
            &browser.get(&format!("{path}/{}", Uuid::new_v4()), "").await,
            StatusCode::NOT_FOUND,
        );
    }
    let workspace = json(
        browser.get("/api/project/admin/workspace", "").await,
        StatusCode::OK,
    )
    .await;
    assert!(workspace.get("mcp").is_none());
    assert!(workspace.get("events").is_none());
    assert!(workspace.get("clients").is_none());
    assert!(workspace["applications"].is_array());

    let inspect = async |resource: &Value, tokens: &Value| {
        json(
            browser
                .basic_form(
                    "/oauth/introspect",
                    resource["id"].as_str().unwrap().parse().unwrap(),
                    &reveal_written_secret(&browser, resource, "mcp-resource").await,
                    &[("token", tokens["access_token"].as_str().unwrap())],
                )
                .await,
            StatusCode::OK,
        )
        .await
    };
    for (resource, tokens) in [(&a, &a_tokens), (&b, &b_tokens)] {
        assert_eq!(
            inspect(resource, &oidc_tokens).await,
            json!({"active":false})
        );
        assert_eq!(inspect(resource, tokens).await["active"], true);
        status(&browser.userinfo(tokens).await, StatusCode::UNAUTHORIZED);
    }
    let refresh_a = a_tokens["refresh_token"].as_str().unwrap();
    status(
        &browser
            .form(
                "/oauth/revoke",
                &[
                    ("client_id", id),
                    ("client_secret", secret),
                    ("token", refresh_a),
                ],
            )
            .await,
        StatusCode::OK,
    );
    let refresh = async |tokens: &Value, resource| {
        browser
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", id),
                    ("client_secret", secret),
                    ("resource", resource),
                    ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                ],
            )
            .await
    };
    assert_eq!(
        json(refresh(&a_tokens, A).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    assert_eq!(inspect(&a, &a_tokens).await, json!({"active":false}));
    assert_eq!(inspect(&b, &b_tokens).await["active"], true);
    let b_refreshed = json(refresh(&b_tokens, B).await, StatusCode::OK).await;
    assert_eq!(inspect(&b, &b_refreshed).await["active"], true);
    assert_eq!(
        json(browser.userinfo(&oidc_tokens).await, StatusCode::OK).await["sub"],
        member.to_string()
    );
    let mut tx = db.begin().await.unwrap();
    sqlx::query("SELECT id FROM projects WHERE id=$1 FOR UPDATE")
        .bind(project)
        .execute(&mut *tx)
        .await
        .unwrap();
    let resource_id = |value: &Value| value["id"].as_str().unwrap().parse::<Uuid>().unwrap();
    let (first, second) = (resource_id(&a), resource_id(&b));
    let surviving_grant: (Uuid, String) = sqlx::query_as(
        "SELECT id,xmin::text FROM mcp_grants WHERE project_id=$1 AND resource_id=$2",
    )
    .bind(project)
    .bind(second)
    .fetch_one(&mut *tx)
    .await
    .unwrap();
    sqlx::query("DELETE FROM mcp_user_scopes WHERE project_id=$1 AND user_id=$2")
        .bind(project)
        .bind(member)
        .execute(&mut *tx)
        .await
        .unwrap();
    mcp::narrow(
        &mut tx,
        project,
        mcp::NarrowTarget::Users {
            ids: &[member],
            resource: Some(first),
        },
    )
    .await
    .unwrap();
    let surviving: Vec<(Uuid, String)> =
        sqlx::query_as("SELECT id,xmin::text FROM mcp_grants WHERE project_id=$1")
            .bind(project)
            .fetch_all(&mut *tx)
            .await
            .unwrap();
    assert_eq!(surviving, [surviving_grant]);
    tx.rollback().await.unwrap();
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
    assert_eq!(detail["summary"]["application_count"], 2);
    assert_eq!(detail["summary"]["resource_count"], 2);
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
    let seed_dynamic_client = async |approved| {
        sqlx::query(
            "INSERT INTO oauth_clients (project_id,id,name,client_type,token_auth_method,revision,
                oidc_enabled,dynamic,dynamic_approved)
             VALUES ($1,gen_random_uuid(),'Lifecycle fixture','native_public','none',
                gen_random_uuid(),false,true,$2)",
        )
        .bind(bound)
        .bind(approved)
        .execute(db)
        .await
        .unwrap();
    };
    let dynamic_approvals = async || {
        sqlx::query_scalar::<_, bool>(
            "SELECT dynamic_approved FROM oauth_clients WHERE project_id=$1 AND dynamic
             ORDER BY dynamic_approved",
        )
        .bind(bound)
        .fetch_all(db)
        .await
        .unwrap()
    };
    seed_dynamic_client(true).await;
    seed_dynamic_client(false).await;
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
    assert_eq!(dynamic_approvals().await, [true]);
    status(
        &instance.get(&format!("{bound_path}/audit"), "").await,
        StatusCode::OK,
    );
    seed_dynamic_client(false).await;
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
    assert_eq!(dynamic_approvals().await, [true]);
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

#[tokio::test]
async fn oidc_codes_exchange_concurrently_under_a_signing_expiry_lease() {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, user) = oauth_test_project(&db).await;
    let client = json(
        browser
            .json(
                Method::POST,
                "/api/project/admin/applications",
                json!({
                    "name":"Concurrent OIDC client","oidc_enabled":true,"consent_mode":"implicit",
                    "token_auth_method":"client_secret_post","redirect_uris":[WEBSITE_URI],
                }),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let client_id = client["id"].as_str().unwrap();
    sqlx::query("INSERT INTO website_grants (project_id,client_id,user_id) VALUES ($1,$2,$3)")
        .bind(project)
        .bind(client_id.parse::<Uuid>().unwrap())
        .bind(user)
        .execute(&db)
        .await
        .unwrap();

    let kid = Uuid::new_v4();
    let (encrypted, jwk) = security::signing_key(&TEST_KEK, 1, project, kid)
        .await
        .unwrap();
    sqlx::query("INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk) VALUES ($1,$2,1,$3,$4)")
        .bind(project).bind(kid).bind(&encrypted).bind(&jwk).execute(&db).await.unwrap();

    let verifier = security::token();
    let issue_code = async || {
        let path = authorization_path(client_id, WEBSITE_URI, &verifier, "none", "openid", None);
        param(&location(&browser.get(&path, "").await), "code")
    };
    let client_secret = reveal_written_secret(&browser, &client, "website").await;
    let exchange = async |code: &str| {
        browser
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", client_id),
                    ("client_secret", &client_secret),
                    ("redirect_uri", WEBSITE_URI),
                    ("code_verifier", &verifier),
                    ("code", code),
                ],
            )
            .await
    };
    let verify = |response: &Value| {
        let token = response["id_token"].as_str().unwrap();
        assert_eq!(decode_header(token).unwrap().kid, Some(kid.to_string()));
        let key = DecodingKey::from_rsa_components(
            jwk["n"].as_str().unwrap(),
            jwk["e"].as_str().unwrap(),
        )
        .unwrap();
        let mut rules = Validation::new(Algorithm::RS256);
        rules.set_audience(&[client_id]);
        rules.set_issuer(&[format!("https://{LOGIN}")]);
        let claims = decode::<Value>(token, &key, &rules).unwrap().claims;
        assert_eq!(claims["sub"], user.to_string());
        claims["exp"].as_i64().unwrap()
    };
    let first = json(exchange(&issue_code().await).await, StatusCode::OK).await;
    let expiry = verify(&first);
    let lease: i64 = sqlx::query_scalar("SELECT last_token_expires FROM signing_keys")
        .fetch_one(&db)
        .await
        .unwrap();
    assert_eq!(lease, expiry + signing_keys::EXPIRY_LEASE);

    let code_a = issue_code().await;
    let code_b = issue_code().await;
    let mut lock = db.begin().await.unwrap();
    sqlx::query("SELECT kid FROM signing_keys FOR UPDATE")
        .fetch_one(&mut *lock)
        .await
        .unwrap();
    let (distinct, a, b) = tokio::time::timeout(Duration::from_secs(5), async {
        tokio::join!(exchange(&code_a), exchange(&code_b), exchange(&code_b))
    })
    .await
    .expect("covered lease should allow exchanges with the signing row locked");
    lock.rollback().await.unwrap();
    verify(&json(distinct, StatusCode::OK).await);
    let (winner, replay) = if a.status() == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    verify(&json(winner, StatusCode::OK).await);
    assert_eq!(
        json(replay, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );

    // A changed envelope with the same key ID and KEK version must miss the cache.
    let code = issue_code().await;
    sqlx::query("UPDATE signing_keys SET encrypted_key=decode('01','hex')")
        .execute(&db)
        .await
        .unwrap();
    status(&exchange(&code).await, StatusCode::INTERNAL_SERVER_ERROR);
    sqlx::query("UPDATE signing_keys SET encrypted_key=$1")
        .bind(encrypted)
        .execute(&db)
        .await
        .unwrap();
    verify(&json(exchange(&code).await, StatusCode::OK).await);
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn mcp_refresh_serializes_replay_per_family_and_leaves_other_requests_free() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, first_user) = oauth_test_project(&db).await;
    let other_user = Uuid::new_v4();
    let proof = security::token();
    sqlx::query("INSERT INTO project_users (project_id,id,email,password_hash) VALUES ($1,$2,'second@example.org','unused')")
        .bind(project).bind(other_user).execute(&db).await.unwrap();
    sqlx::query("INSERT INTO project_sessions (project_id,user_id,digest) VALUES ($1,$2,$3)")
        .bind(project)
        .bind(other_user)
        .bind(security::digest(&proof))
        .execute(&db)
        .await
        .unwrap();
    let other = Browser {
        session: format!("{}={proof}", project::COOKIE),
        delivery_session: None,
        ..browser.clone()
    };
    let resource = json(
        browser
            .json(
                Method::POST,
                "/api/project/admin/resources",
                json!({
                    "name":"Concurrent resource","uri":MCP_URI,
                    "scopes":[{"scope":"docs:read","description":"Read documents"}],
                }),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let resource_id = resource["id"].as_str().unwrap().parse::<Uuid>().unwrap();
    let client = json(browser.json(Method::POST, "/api/project/admin/applications", json!({
        "name":"Concurrent MCP client","oidc_enabled":false,"client_type":"native_public",
        "token_auth_method":"none",
        "redirect_uris":[LOOPBACK],
        "resource_grants":[{"resource_id":resource_id,"scopes":["docs:read"],"allow_offline":true}],
    }), "").await, StatusCode::OK).await;
    let client_id = client["id"].as_str().unwrap();
    for user in [first_user, other_user] {
        status(&browser.json(Method::POST, "/api/project/admin/mcp/access", json!({
            "resource":resource_id,"scope":"docs:read","kind":"member","subject":user,"allow":true
        }), "").await, StatusCode::NO_CONTENT);
    }
    let verifier = security::token();
    let first = approve_resource(&browser, client_id, LOOPBACK, &verifier).await;
    let second = approve_resource(&other, client_id, LOOPBACK, &verifier).await;
    let refresh = async |tokens: &Value| {
        browser
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("resource", MCP_URI),
                    ("client_id", client_id),
                    ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                ],
            )
            .await
    };
    let resource_secret = reveal_written_secret(&browser, &resource, "mcp-resource").await;
    let inspect = async |tokens: &Value| {
        json(
            browser
                .basic_form(
                    "/oauth/introspect",
                    resource_id,
                    &resource_secret,
                    &[("token", tokens["access_token"].as_str().unwrap())],
                )
                .await,
            StatusCode::OK,
        )
        .await["active"]
            .as_bool()
            .unwrap()
    };

    let mut lock = db.begin().await.unwrap();
    let first_grant: Uuid =
        sqlx::query_scalar("SELECT id FROM mcp_grants WHERE user_id=$1 FOR UPDATE")
            .bind(first_user)
            .fetch_one(&mut *lock)
            .await
            .unwrap();
    let concurrent_requests = async {
        // Both attempts reach their parent locks before their token snapshot.
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM pg_stat_activity a
                 WHERE a.wait_event_type='Lock' AND a.query LIKE 'SELECT f.grant_id,g.user_id,g.scopes%'
                 AND EXISTS(SELECT FROM pg_locks l WHERE l.pid=a.pid AND l.relation='mcp_grants'::regclass)",
            ).fetch_one(&db).await.unwrap();
            if waiting == 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(inspect(&first).await);
        let unrelated = json(refresh(&second).await, StatusCode::OK).await;
        assert!(inspect(&unrelated).await);
        lock.rollback().await.unwrap();
        unrelated
    };
    let (a, b, unrelated) = tokio::time::timeout(Duration::from_secs(10), async {
        tokio::join!(refresh(&first), refresh(&first), concurrent_requests)
    })
    .await
    .expect("other families and introspection should proceed while refresh waits");
    let (winner, replay) = if a.status() == StatusCode::OK {
        (a, b)
    } else {
        (b, a)
    };
    let winner = json(winner, StatusCode::OK).await;
    assert_eq!(
        json(replay, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    assert!(!inspect(&first).await);
    assert!(!inspect(&winner).await);
    assert!(inspect(&unrelated).await);
    assert_eq!(
        json(refresh(&winner).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    for (table, field) in [
        ("mcp_grants", "id"),
        ("mcp_refresh_families", "grant_id"),
        ("mcp_refresh_tokens", "grant_id"),
        ("mcp_tokens", "grant_id"),
    ] {
        assert!(
            !sqlx::query_scalar::<_, bool>(&format!(
                "SELECT EXISTS(SELECT FROM {table} WHERE {field}=$1)"
            ))
            .bind(first_grant)
            .fetch_one(&db)
            .await
            .unwrap(),
            "{table}"
        );
    }
    assert_eq!(sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM audit_events WHERE project_id=$1 AND action='mcp.refresh_replay_revoked'"
    ).bind(project).fetch_one(&db).await.unwrap(), 1);
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn session_activity_is_throttled_and_prune_preserves_live_sessions() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, _) = oauth_test_project(&db).await;
    let console_user = Uuid::new_v4();
    let console_proof = security::token();
    let console_id: Uuid = sqlx::query_scalar(
        "INSERT INTO console_users (id,email,password_hash)
         VALUES ($1,'administrator@example.org','unused') RETURNING id",
    )
    .bind(console_user)
    .fetch_one(&db)
    .await
    .unwrap();
    let console_session: Uuid = sqlx::query_scalar(
        "INSERT INTO console_sessions (user_id,digest) VALUES ($1,$2) RETURNING id",
    )
    .bind(console_id)
    .bind(security::digest(&console_proof))
    .fetch_one(&db)
    .await
    .unwrap();
    let app = oauth_test_app(&db).await;
    let instance = Browser {
        router: console::router()
            .route_layer(middleware::from_fn_with_state(
                app.clone(),
                console::boundary,
            ))
            .with_state(app),
        host: ADMIN,
        session: format!("{}={console_proof}", console::COOKIE),
        csrf: security::token(),
        delivery_session: Some(console_session),
    };

    for (browser, route, table, idle) in [
        (
            &browser,
            "/api/project/account",
            "project_sessions",
            "7 days",
        ),
        (
            &browser,
            "/api/project/admin/workspace",
            "project_sessions",
            "7 days",
        ),
        (
            &instance,
            "/api/console/projects",
            "console_sessions",
            "12 hours",
        ),
    ] {
        let id = browser.delivery_session.unwrap();
        let last_seen = async || {
            sqlx::query_scalar::<_, String>(&format!(
                "SELECT last_seen::text FROM {table} WHERE id=$1"
            ))
            .bind(id)
            .fetch_one(&db)
            .await
            .unwrap()
        };
        let stale: String = sqlx::query_scalar(&format!(
            "UPDATE {table} SET last_seen=clock_timestamp()-interval '2 minutes'
             WHERE id=$1 RETURNING last_seen::text"
        ))
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
        let (a, b) = tokio::join!(browser.get(route, ""), browser.get(route, ""));
        status(&a, StatusCode::OK);
        status(&b, StatusCode::OK);
        let touched = last_seen().await;
        assert_ne!(touched, stale, "{route}");
        status(&browser.get(route, "").await, StatusCode::OK);
        assert_eq!(last_seen().await, touched, "{route}");

        let expired: String = sqlx::query_scalar(&format!(
            "UPDATE {table} SET last_seen=clock_timestamp()-interval '{idle}'-interval '1 second'
             WHERE id=$1 RETURNING last_seen::text"
        ))
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
        status(&browser.get(route, "").await, StatusCode::UNAUTHORIZED);
        assert_eq!(last_seen().await, expired, "{route}");
    }

    sqlx::query(
        "INSERT INTO console_sessions (user_id,digest,expires_at)
        SELECT $1,convert_to('expired-'||i,'UTF8'),clock_timestamp()-interval '1 day'
        FROM generate_series(1,$2) i",
    )
    .bind(console_id)
    .bind(PRUNE_BATCH as i32)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query("INSERT INTO console_sessions (user_id,digest) VALUES ($1,'live')")
        .bind(console_id)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO console_recoveries (user_id,digest,expires_at)
        VALUES ($1,'expired',clock_timestamp()-interval '1 day')",
    )
    .bind(console_id)
    .execute(&db)
    .await
    .unwrap();
    prune_expired(&db).await;
    let sessions: Vec<Vec<u8>> = sqlx::query_scalar("SELECT digest FROM console_sessions")
        .fetch_all(&db)
        .await
        .unwrap();
    assert_eq!(sessions, [b"live".to_vec()]);
    for table in ["project_sessions", "console_recoveries"] {
        assert_eq!(
            sqlx::query_scalar::<_, i64>(&format!("SELECT count(*) FROM {table}"))
                .fetch_one(&db)
                .await
                .unwrap(),
            0,
            "{table}"
        );
    }
    assert_eq!(
        sqlx::query_scalar::<_, String>("SELECT state FROM projects WHERE id=$1")
            .bind(project)
            .fetch_one(&db)
            .await
            .unwrap(),
        "active"
    );
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn compressed_assets_negotiate_and_cache_only_successful_hashed_files() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    struct UiDirectory(std::path::PathBuf);
    impl Drop for UiDirectory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let root = UiDirectory(std::env::temp_dir().join(format!("signstead-static-{schema}")));
    let assets = root.0.join("auth/assets");
    std::fs::create_dir_all(&assets).unwrap();
    let name = "entry-AB12_c-d.js";
    let source = b"export {};\n";
    let br = STANDARD.decode("CwWAZXhwb3J0IHt9OwoD").unwrap();
    let gzip = STANDARD
        .decode("H4sIAAAAAAAAA0utKMgvKlGorrXmAgBRRAdACwAAAA==")
        .unwrap();
    std::fs::write(assets.join(name), source).unwrap();
    std::fs::write(assets.join(format!("{name}.br")), &br).unwrap();
    std::fs::write(assets.join(format!("{name}.gz")), &gzip).unwrap();
    std::fs::write(assets.join("entry.js"), source).unwrap();
    std::fs::write(assets.join("page-AB12_c-d.html"), "<!doctype html>").unwrap();
    std::fs::write(root.0.join("auth/auth.html"), "<!doctype html>").unwrap();

    let (browser, project, _) = oauth_test_project_with_ui(&db, Some(&root.0)).await;
    let path = format!("/assets/{name}");
    let get = async |host: &str, path: &str, accept: &str, since: Option<&str>| {
        let mut req = Request::get(path)
            .header(header::HOST, host)
            .header(header::ACCEPT_ENCODING, accept);
        if let Some(since) = since {
            req = req.header(header::IF_MODIFIED_SINCE, since);
        }
        browser
            .router
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
    };
    let immutable = "public, max-age=31536000, immutable";
    let mut last_modified = String::new();
    for (accept, content_encoding, expected) in [
        ("br, gzip;q=0.5", Some("br"), br.as_slice()),
        ("br;q=0, gzip", Some("gzip"), gzip.as_slice()),
        ("identity", None, source.as_slice()),
    ] {
        let response = get(LOGIN, &path, accept, None).await;
        status(&response, StatusCode::OK);
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], immutable);
        assert_eq!(headers[header::VARY], "Accept-Encoding");
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            content_encoding
        );
        last_modified = headers[header::LAST_MODIFIED].to_str().unwrap().to_owned();
        assert_eq!(
            to_bytes(response.into_body(), 512).await.unwrap().as_ref(),
            expected
        );
    }
    let unchanged = get(LOGIN, &path, "identity", Some(&last_modified)).await;
    status(&unchanged, StatusCode::NOT_MODIFIED);
    assert_eq!(unchanged.headers()[header::CACHE_CONTROL], immutable);
    assert_eq!(unchanged.headers()[header::VARY], "Accept-Encoding");

    for (path, code) in [
        ("/login", StatusCode::OK),
        ("/assets/entry.js", StatusCode::OK),
        ("/assets/page-AB12_c-d.html", StatusCode::OK),
        ("/assets/missing-AB12_c-d.js", StatusCode::NOT_FOUND),
        ("/api/project/csrf", StatusCode::OK),
        ("/.well-known/openid-configuration", StatusCode::OK),
        ("/.well-known/oauth-authorization-server", StatusCode::OK),
    ] {
        let response = get(LOGIN, path, "br", None).await;
        status(&response, code);
        assert_eq!(
            response.headers()[header::CACHE_CONTROL],
            "no-store",
            "{path}"
        );
    }
    let token_endpoint = browser
        .form("/oauth/token", &[("grant_type", "refresh_token")])
        .await;
    status(&token_endpoint, StatusCode::UNAUTHORIZED);
    assert_eq!(token_endpoint.headers()[header::CACHE_CONTROL], "no-store");
    let wrong_host = get(ADMIN, &path, "br", None).await;
    status(&wrong_host, StatusCode::NOT_FOUND);
    assert_eq!(wrong_host.headers()[header::CACHE_CONTROL], "no-store");
    for state in ["suspended", "retired"] {
        sqlx::query("UPDATE projects SET state=$2 WHERE id=$1")
            .bind(project)
            .bind(state)
            .execute(&db)
            .await
            .unwrap();
        let response = get(LOGIN, &path, "br", None).await;
        status(&response, StatusCode::NOT_FOUND);
        assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    }
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn jwt_resource_tokens_and_dynamic_consent() {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
    let issuer = format!("https://{LOGIN}");
    let keyring = kek::Keyring::test_only(TEST_KEK);
    kek::initialize(&db, &keyring).await.unwrap();
    let kid = Uuid::new_v4();
    let (encrypted, jwk) = security::signing_key(&TEST_KEK, 1, project, kid)
        .await
        .unwrap();
    sqlx::query("INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk) VALUES ($1,$2,1,$3,$4)")
        .bind(project).bind(kid).bind(encrypted).bind(jwk).execute(&db).await.unwrap();

    let jwt_admin = Browser {
        delivery_session: None,
        ..browser.clone()
    };
    let scopes = json!([{"scope":"notes:write","description":"Edit notes"},{"scope":"notes:read","description":"Read notes"}]);
    let mut create = json!({"name":"Notes","uri":MCP_URI,"scopes":scopes,"jwt_include_email":true});
    let resources = "/api/project/admin/resources";
    let error = post_json(&browser, resources, create.clone(), StatusCode::BAD_REQUEST).await;
    assert_eq!(error["error"], "invalid_mcp_resource");
    create["access_token_format"] = json!("jwt");
    create["allow_dynamic_offline"] = json!(true);
    let error = post_json(
        &jwt_admin,
        resources,
        create.clone(),
        StatusCode::BAD_REQUEST,
    )
    .await;
    assert_eq!(error["error"], "invalid_mcp_resource");
    create["allow_dynamic_registration"] = json!(true);
    let resource = post_json(&jwt_admin, resources, create, StatusCode::OK).await;
    assert!(resource.get("secret").is_none() && resource.get("credential_id").is_none());
    let resource_path = format!("{resources}/{}", resource["id"].as_str().unwrap());
    let get_resource = async || json(browser.get(&resource_path, "").await, StatusCode::OK).await;
    let configured = get_resource().await;
    assert_eq!(configured["access_token_format"], "jwt");
    assert_eq!(configured["secret_revision"], Value::Null);
    assert_eq!(configured["allow_dynamic_offline"], true);

    let metadata = json(
        browser
            .get("/.well-known/oauth-authorization-server", "")
            .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        metadata["registration_endpoint"],
        format!("{issuer}/oauth/register")
    );
    assert_eq!(
        metadata["grant_types_supported"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        metadata["scopes_supported"],
        json!(["notes:read", "notes:write", "offline_access"])
    );
    for scope in ["notes:read", "notes:write"] {
        status(&browser.json(Method::POST, "/api/project/admin/mcp/access", json!({
            "resource":resource["id"], "scope":scope, "kind":"member", "subject":member, "allow":true
        }), "").await, StatusCode::NO_CONTENT);
    }

    let register = async |metadata: Value| {
        browser
            .request(
                Method::POST,
                "/oauth/register",
                Some(("application/json", metadata.to_string())),
                "",
                Some("https://client.example.org"),
                false,
            )
            .await
    };
    let response = register(
        json!({"client_name":" Notes Connector ", "redirect_uris":[LOOPBACK, WEBSITE_URI],
               "token_endpoint_auth_method":"none", "grant_types":["authorization_code","refresh_token"]}),
    )
    .await;
    assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let registration = json(response, StatusCode::CREATED).await;
    assert_eq!(registration["client_name"], "Notes Connector");
    assert_eq!(
        registration["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(registration["response_types"], json!(["code"]));
    assert_eq!(registration["token_endpoint_auth_method"], "none");
    assert!(registration.get("client_secret").is_none());
    assert!(registration["client_id_issued_at"].as_i64().unwrap() > 0);
    let client = registration["client_id"].as_str().unwrap();
    let app_path = format!("/api/project/admin/applications/{client}");
    status(&browser.get(&app_path, "").await, StatusCode::NOT_FOUND);
    assert_eq!(get_resource().await["clients"], json!([]));

    let verifier = security::token();
    let challenge = security::encode(&security::digest(&verifier));
    let authorize = |scope: Option<&str>| {
        let mut fields = vec![
            ("client_id", client),
            ("redirect_uri", LOOPBACK),
            ("response_type", "code"),
            ("state", "dynamic"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        if let Some(scope) = scope {
            fields.push(("scope", scope));
        }
        format!("/oauth/authorize?{}", query(&fields))
    };
    let explicit_empty = browser.get(&authorize(Some("")), "").await;
    assert_eq!(param(&location(&explicit_empty), "error"), "invalid_scope");
    let approve = async |response: &Response, offline, share_email, scopes: &[&str]| {
        let request = pending(response);
        let context = json(
            mcp_consent_context(&browser, &request).await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(context["status"], "consent");
        assert_eq!(context["share_email"], share_email);
        assert_eq!(context["email"], MEMBER);
        assert_eq!(context["offline"], offline);
        let actual_scopes: Vec<_> = context["scopes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["scope"].as_str().unwrap())
            .collect();
        assert_eq!(actual_scopes, scopes);
        let decision = json(browser.json(Method::POST, "/api/project/mcp/consent", json!({
                "transaction":request.0, "review":context["review"], "allow":true, "offline":offline
            }), &request.1).await, StatusCode::OK).await;
        param(
            &Url::parse(decision["location"].as_str().unwrap()).unwrap(),
            "code",
        )
    };
    let all_scopes = ["notes:read", "notes:write"];
    let response = browser.get(&authorize(Some("offline_access")), "").await;
    let code = approve(&response, true, true, &all_scopes).await;
    let application = json(browser.get(&app_path, "").await, StatusCode::OK).await;
    assert_eq!(application["dynamic"], true);
    assert_eq!(get_resource().await["clients"][0]["dynamic"], true);
    let edit = browser.json(Method::PATCH, &app_path, json!({
        "revision":application["revision"], "name":"Approved notes client", "oidc_enabled":true
    }), "").await;
    status(&edit, StatusCode::OK);
    assert_eq!(
        json(browser.get(&app_path, "").await, StatusCode::OK).await["oidc_enabled"],
        false
    );

    let wrong = Some("https://other.example.org/mcp");
    assert_eq!(
        json(
            token_exchange(&browser, client, &code, LOOPBACK, &verifier, wrong).await,
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid_target"
    );
    let response = token_exchange(&browser, client, &code, LOOPBACK, &verifier, None).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    let tokens = json(response, StatusCode::OK).await;
    assert_eq!(tokens["expires_in"], 300);
    assert_eq!(tokens["token_type"], "Bearer");
    let decoding_key = async |expected_kid: Uuid| {
        let jwks = json(browser.get("/oauth/jwks", "").await, StatusCode::OK).await;
        let jwk = jwks["keys"]
            .as_array()
            .unwrap()
            .iter()
            .find(|key| key["kid"] == expected_kid.to_string())
            .unwrap();
        DecodingKey::from_rsa_components(jwk["n"].as_str().unwrap(), jwk["e"].as_str().unwrap())
            .unwrap()
    };
    let inspect = async |tokens: &Value, expected_kid: Uuid, email| {
        let token = tokens["access_token"].as_str().unwrap();
        let header = decode_header(token).unwrap();
        assert_eq!(header.alg, Algorithm::RS256);
        assert_eq!(header.typ.as_deref(), Some("at+jwt"));
        assert_eq!(header.kid, Some(expected_kid.to_string()));
        let key = decoding_key(expected_kid).await;
        let mut rules = Validation::new(Algorithm::RS256);
        rules.set_audience(&[MCP_URI]);
        rules.set_issuer(&[&issuer]);
        let claims = decode::<Value>(token, &key, &rules).unwrap().claims;
        let iat = claims["iat"].as_i64().unwrap();
        let exp = claims["exp"].as_i64().unwrap();
        let jti: Uuid = claims["jti"].as_str().unwrap().parse().unwrap();
        assert_eq!(jti.get_version_num(), 4);
        assert_eq!(exp - iat, tokens["expires_in"].as_i64().unwrap());
        let mut expected = json!({"iss":issuer,"aud":MCP_URI,"sub":member,"client_id":client,
            "scope":"notes:read notes:write","iat":iat,"exp":exp,"jti":jti});
        if email {
            expected["email"] = json!(MEMBER);
            expected["email_verified"] = json!(false);
        }
        assert_eq!(claims, expected);
        (exp, jti)
    };
    let (expiry, jti) = inspect(&tokens, kid, true).await;
    let lease = async || {
        sqlx::query_scalar::<_, i64>("SELECT last_token_expires FROM signing_keys WHERE kid=$1")
            .bind(kid)
            .fetch_one(&db)
            .await
            .unwrap()
    };
    assert_eq!(lease().await, expiry + signing_keys::EXPIRY_LEASE);

    let renewal = tokens["refresh_token"].as_str().unwrap();
    let refresh = async |token: &str, resource, scope| {
        let mut fields = vec![
            ("grant_type", "refresh_token"),
            ("client_id", client),
            ("refresh_token", token),
        ];
        if let Some(resource) = resource {
            fields.push(("resource", resource));
        }
        if let Some(scope) = scope {
            fields.push(("scope", scope));
        }
        browser.form("/oauth/token", &fields).await
    };
    assert_eq!(
        json(refresh(renewal, wrong, None).await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_target"
    );
    let oversized = format!("offline_access{}", " ".repeat(2048));
    for scope in ["", "  ", "notes:delete offline_access", &oversized] {
        assert_eq!(
            json(
                refresh(renewal, None, Some(scope)).await,
                StatusCode::BAD_REQUEST,
            )
            .await["error"],
            "invalid_scope"
        );
    }
    // Force renewal of the lease and shorten the family to exercise the expiry clamp.
    sqlx::query("UPDATE signing_keys SET last_token_expires=0")
        .execute(&db)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE mcp_refresh_families SET expires_at=clock_timestamp()+interval '90 seconds'",
    )
    .execute(&db)
    .await
    .unwrap();
    let response = refresh(renewal, None, Some("offline_access")).await;
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(response.headers()[header::PRAGMA], "no-cache");
    let refreshed = json(response, StatusCode::OK).await;
    assert_eq!(refreshed["scope"], "notes:read notes:write");
    let (expiry, rotated_jti) = inspect(&refreshed, kid, true).await;
    assert!((85..=90).contains(&refreshed["expires_in"].as_i64().unwrap()));
    assert_ne!(jti, rotated_jti);
    assert_eq!(lease().await, expiry + signing_keys::EXPIRY_LEASE);
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mcp_tokens")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );

    let next = Uuid::new_v4();
    signing_keys::rotate(&db, project, "publish", next, Some(&keyring))
        .await
        .unwrap();
    sqlx::query(
        "UPDATE signing_keys SET published_at=clock_timestamp()-interval '1 hour' WHERE kid=$1",
    )
    .bind(next)
    .execute(&db)
    .await
    .unwrap();
    signing_keys::rotate(&db, project, "activate", next, Some(&keyring))
        .await
        .unwrap();
    assert!(matches!(
        signing_keys::rotate(&db, project, "retire", kid, None).await,
        Err(Error(_, "signing_key_retention_window"))
    ));
    inspect(&tokens, kid, true).await;
    inspect(&refreshed, kid, true).await;
    let narrowed = json(
        refresh(
            refreshed["refresh_token"].as_str().unwrap(),
            Some(MCP_URI),
            Some("notes:read offline_access"),
        )
        .await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(narrowed["scope"], "notes:read");
    assert!(narrowed["refresh_token"].is_string());

    let updated = browser
        .json(
            Method::PATCH,
            &resource_path,
            json!({
                "revision":resource["revision"], "jwt_include_email":false
            }),
            "",
        )
        .await;
    status(&updated, StatusCode::OK);
    let response = browser.get(&authorize(None), "").await;
    let unshared = approve(&response, false, false, &all_scopes).await;
    let no_email = json(
        token_exchange(&browser, client, &unshared, LOOPBACK, &verifier, None).await,
        StatusCode::OK,
    )
    .await;
    inspect(&no_email, next, false).await;
    assert!(no_email.get("refresh_token").is_none());

    let nonce_request = authorize(Some("openid notes:read"));
    for malformed in ["nonce=%FF", "nonce=abc%C3%28def", "%6eonce=%FF"] {
        let response = browser
            .get(&format!("{nonce_request}&{malformed}"), "")
            .await;
        status(&response, StatusCode::SEE_OTHER);
        assert_eq!(param(&location(&response), "error"), "invalid_request");
    }
    let response = browser
        .get(&format!("{nonce_request}&nonce=before%00after"), "")
        .await;
    status(&response, StatusCode::SEE_OTHER);
    assert_eq!(location(&response).path(), "/consent");
    let code = approve(&response, false, false, &["notes:read"]).await;
    let tokens = json(
        token_exchange(&browser, client, &code, LOOPBACK, &verifier, None).await,
        StatusCode::OK,
    )
    .await;
    let key = decoding_key(next).await;
    let mut rules = Validation::new(Algorithm::RS256);
    rules.set_audience(&[client]);
    rules.set_issuer(&[&issuer]);
    let id_token = tokens["id_token"].as_str().unwrap();
    let identity = decode::<Value>(id_token, &key, &rules).unwrap().claims;
    assert_eq!(
        identity["nonce"].as_str().unwrap().as_bytes(),
        b"before\0after"
    );

    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn connector_registration_authorization_and_identity_tokens() {
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
    let issuer = format!("https://{LOGIN}");
    let kid = Uuid::new_v4();
    let (encrypted, jwk) = security::signing_key(&TEST_KEK, 1, project, kid)
        .await
        .unwrap();
    sqlx::query("INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk) VALUES ($1,$2,1,$3,$4)")
        .bind(project).bind(kid).bind(encrypted).bind(jwk).execute(&db).await.unwrap();

    const SECOND: &str = "https://second.example.org/mcp";
    const OPAQUE: &str = "https://opaque.example.org/mcp";
    const OP: &str = "files:read";
    let create = async |uri, format, email, offline| {
        let resource = post_json(
            &browser,
            "/api/project/admin/resources",
            json!({
                "name":uri,"uri":uri,"access_token_format":format,"jwt_include_email":email,
                "allow_dynamic_registration":true,"allow_dynamic_offline":offline,
                "scopes":[{"scope":OP,"description":"Read files"}],
            }),
            StatusCode::OK,
        )
        .await;
        status(&browser.json(Method::POST, "/api/project/admin/mcp/access", json!({
            "resource":resource["id"],"scope":OP,"kind":"member","subject":member,"allow":true
        }), "").await, StatusCode::NO_CONTENT);
        resource
    };
    let primary = create(MCP_URI, "jwt", false, true).await;
    let secondary = create(SECOND, "jwt", true, false).await;
    let opaque = create(OPAQUE, "opaque", false, false).await;
    let client_count = async || {
        sqlx::query_as::<_, (i64, i64, i64)>(
            "SELECT (SELECT count(*) FROM oauth_clients), (SELECT count(*) FROM client_resource_access),
                    (SELECT count(*) FROM client_resource_scopes)",
        )
        .fetch_one(&db).await.unwrap()
    };
    let register = async |scope: &str, expected| {
        post_json(
            &browser,
            "/oauth/register",
            json!({
                "redirect_uris":[WEBSITE_URI],"token_endpoint_auth_method":"none",
                "grant_types":["authorization_code"],"scope":scope,
            }),
            expected,
        )
        .await
    };
    let before = client_count().await;
    let too_many_operations = (0..25)
        .map(|i| format!("op:{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    let too_many_tokens = [OP; 29].join(" ");
    for scope in [
        "openid email",
        "openid email offline_access",
        "email files:read",
        &too_many_operations,
        &too_many_tokens,
        "files:read unknown",
    ] {
        assert_eq!(
            register(scope, StatusCode::BAD_REQUEST).await["error"],
            "invalid_client_metadata"
        );
        assert_eq!(client_count().await, before);
    }

    let verifier = security::token();
    let challenge = security::encode(&security::digest(&verifier));
    let authorize = async |client: &str,
                           uri: Option<&str>,
                           scope: &str,
                           prompt: Option<&str>,
                           nonce: Option<&str>| {
        let mut params = vec![
            ("client_id", client),
            ("redirect_uri", WEBSITE_URI),
            ("response_type", "code"),
            ("state", "keep"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
            ("scope", scope),
            ("ui_locales", "en-US"),
        ];
        params.extend(uri.map(|v| ("resource", v)));
        params.extend(prompt.map(|v| ("prompt", v)));
        params.extend(nonce.map(|v| ("nonce", v)));
        browser
            .get(&format!("/oauth/authorize?{}", query(&params)), "")
            .await
    };
    let context = async |request: &(String, String)| {
        json(mcp_consent_context(&browser, request).await, StatusCode::OK).await
    };
    let decide = async |request: &(String, String), review: &Value, allow, offline| {
        browser
            .json(
                Method::POST,
                "/api/project/mcp/consent",
                json!({
                    "transaction":request.0,"review":review,"allow":allow,"offline":offline,
                }),
                &request.1,
            )
            .await
    };
    let approve = async |request: &(String, String), review: &Value, offline| {
        let decision = json(decide(request, review, true, offline).await, StatusCode::OK).await;
        param(
            &Url::parse(decision["location"].as_str().unwrap()).unwrap(),
            "code",
        )
    };
    let jwks = json(browser.get("/oauth/jwks", "").await, StatusCode::OK).await;
    let jwk = &jwks["keys"][0];
    assert_eq!(jwk["kid"], kid.to_string());
    let key =
        DecodingKey::from_rsa_components(jwk["n"].as_str().unwrap(), jwk["e"].as_str().unwrap())
            .unwrap();
    let verify = |token: &Value, typ, audience: &str| {
        let token = token.as_str().unwrap();
        let header = decode_header(token).unwrap();
        assert_eq!(header.typ.as_deref(), Some(typ));
        assert_eq!(header.kid.as_deref(), jwk["kid"].as_str());
        let mut rules = Validation::new(Algorithm::RS256);
        rules.set_issuer(&[&issuer]);
        rules.set_audience(&[audience]);
        let claims = decode::<Value>(token, &key, &rules).unwrap().claims;
        assert_eq!(claims["aud"], audience);
        assert_eq!(claims["sub"], member.to_string());
        claims
    };
    let refresh = async |client: &str, token: &str, scope: &str| {
        browser
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", client),
                    ("refresh_token", token),
                    ("scope", scope),
                ],
            )
            .await
    };
    let introspect = async |token: &Value| {
        json(
            browser
                .basic_form(
                    "/oauth/introspect",
                    opaque["id"].as_str().unwrap().parse().unwrap(),
                    &reveal_written_secret(&browser, &opaque, "mcp-resource").await,
                    &[("token", token.as_str().unwrap())],
                )
                .await,
            StatusCode::OK,
        )
        .await
    };
    for registered_scope in ["email files:read openid offline_access", "files:read"] {
        let registration = register(registered_scope, StatusCode::CREATED).await;
        let client = registration["client_id"].as_str().unwrap();
        assert_eq!(
            registration["grant_types"],
            json!(["authorization_code", "refresh_token"])
        );
        assert_eq!(
            registration["scope"],
            if registered_scope.contains("openid") {
                "files:read openid email offline_access"
            } else {
                "files:read offline_access"
            }
        );
        let allowed: Vec<(Uuid, bool)> = sqlx::query_as(
            "SELECT resource_id,allow_offline FROM client_resource_access WHERE project_id=$1 AND client_id=$2",
        ).bind(project).bind(client.parse::<Uuid>().unwrap()).fetch_all(&db).await.unwrap();
        for (resource, offline) in [(&primary, true), (&secondary, false), (&opaque, false)] {
            assert!(
                allowed.contains(&(resource["id"].as_str().unwrap().parse().unwrap(), offline))
            );
        }
        assert_eq!(allowed.len(), 3);

        let response = authorize(
            client,
            Some(MCP_URI),
            "openid email files:read offline_access",
            None,
            Some("connector-nonce"),
        )
        .await;
        assert_eq!(param(&location(&response), "ui_locales"), "en-US");
        let request = pending(&response);
        let review = context(&request).await;
        assert_eq!(review["status"], "consent");
        assert_eq!(review["oidc_scopes"], json!(["openid", "email"]));
        assert_eq!(review["share_email"], false);
        assert_eq!(review["offline"], true);
        let code = approve(&request, &review["review"], true).await;
        let tokens = json(
            token_exchange(
                &browser,
                client,
                &code,
                WEBSITE_URI,
                &verifier,
                Some(MCP_URI),
            )
            .await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(tokens["scope"], OP);
        let access = verify(&tokens["access_token"], "at+jwt", MCP_URI);
        let identity = verify(&tokens["id_token"], "JWT", client);
        assert_eq!(access["scope"], OP);
        assert!(access.get("email").is_none() && access.get("nonce").is_none());
        assert_eq!(identity["nonce"], "connector-nonce");
        assert_eq!(identity["email"], MEMBER);
        assert_eq!(identity["email_verified"], false);
        assert_eq!(
            identity["exp"].as_i64().unwrap() - identity["iat"].as_i64().unwrap(),
            300
        );
        for token in [&tokens["access_token"], &tokens["id_token"]] {
            let response = browser.userinfo(&json!({"access_token":token})).await;
            status(&response, StatusCode::UNAUTHORIZED);
            assert!(
                response.headers()[header::WWW_AUTHENTICATE]
                    .to_str()
                    .unwrap()
                    .contains("invalid_token")
            );
            assert_eq!(introspect(token).await, json!({"active":false}));
        }
        let renewal = tokens["refresh_token"].as_str().unwrap();
        for scope in [
            "openid profile files:read",
            "openid email",
            "email files:read",
        ] {
            assert_eq!(
                json(
                    refresh(client, renewal, scope).await,
                    StatusCode::BAD_REQUEST
                )
                .await["error"],
                "invalid_scope"
            );
        }
        let rotated = json(
            refresh(client, renewal, "openid email files:read").await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(rotated["scope"], OP);
        assert!(rotated.get("id_token").is_none());
        assert_eq!(
            json(refresh(client, renewal, OP).await, StatusCode::BAD_REQUEST).await["error"],
            "invalid_grant"
        );
        assert_eq!(
            json(
                refresh(client, rotated["refresh_token"].as_str().unwrap(), OP).await,
                StatusCode::BAD_REQUEST
            )
            .await["error"],
            "invalid_grant"
        );
    }

    let registration = register(OP, StatusCode::CREATED).await;
    let client = registration["client_id"].as_str().unwrap();
    let max_nonce = "é".repeat(256);
    let large_nonce = format!("{max_nonce}a");
    for (scope, prompt, nonce, error) in [
        ("profile files:read", None, None, "invalid_scope"),
        ("email files:read", Some("none"), None, "invalid_scope"),
        ("openid email", None, None, "invalid_scope"),
        ("openid email offline_access", None, None, "invalid_scope"),
        (OP, None, Some("x"), "invalid_request"),
        ("openid files:read", None, Some(""), "invalid_request"),
        (
            "openid files:read",
            Some("none"),
            Some(large_nonce.as_str()),
            "invalid_request",
        ),
        (
            "openid files:read",
            Some("none"),
            Some(max_nonce.as_str()),
            "consent_required",
        ),
        (
            "openid files:read",
            Some("none login"),
            None,
            "invalid_request",
        ),
        (
            "openid files:read",
            Some("consent consent"),
            None,
            "invalid_request",
        ),
    ] {
        let response = authorize(client, Some(MCP_URI), scope, prompt, nonce).await;
        assert_eq!(param(&location(&response), "error"), error);
    }

    for (uri, share_email, scope, use_nonce) in [
        (MCP_URI, false, "openid profile files:read", false),
        (SECOND, true, "openid profile files:read", false),
        (SECOND, true, "openid profile email files:read", true),
        (OPAQUE, false, "openid email files:read", false),
    ] {
        if use_nonce {
            sqlx::query("UPDATE project_users SET username='connector-user',display_name='Connector User' WHERE id=$1")
                .bind(member).execute(&db).await.unwrap();
        }
        let response = authorize(
            client,
            Some(uri),
            scope,
            None,
            use_nonce.then_some(max_nonce.as_str()),
        )
        .await;
        let request = pending(&response);
        let review = context(&request).await;
        assert_eq!(review["share_email"], share_email);
        let code = approve(&request, &review["review"], false).await;
        let tokens = json(
            token_exchange(&browser, client, &code, WEBSITE_URI, &verifier, Some(uri)).await,
            StatusCode::OK,
        )
        .await;
        let identity = verify(&tokens["id_token"], "JWT", client);
        if scope.contains("email") {
            assert_eq!(identity["email"], MEMBER);
            assert_eq!(identity["email_verified"], false);
        } else {
            assert!(identity.get("email").is_none() && identity.get("email_verified").is_none());
        }
        if use_nonce {
            assert_eq!(identity["nonce"], max_nonce);
            assert_eq!(identity["name"], "Connector User");
            assert_eq!(identity["preferred_username"], "connector-user");
        } else {
            assert!(identity.get("nonce").is_none());
            assert!(identity.get("name").is_none() && identity.get("preferred_username").is_none());
        }
        assert_eq!(tokens["scope"], OP);
        if uri == OPAQUE {
            status(&browser.userinfo(&tokens).await, StatusCode::UNAUTHORIZED);
            assert_eq!(introspect(&tokens["access_token"]).await["active"], true);
        } else {
            let access = verify(&tokens["access_token"], "at+jwt", uri);
            assert_eq!(access.get("email").is_some(), share_email);
            assert_eq!(access["scope"], OP);
            assert!(access.get("nonce").is_none());
        }
    }
    let response = authorize(client, Some(OPAQUE), "openid files:read", None, Some("n")).await;
    let request = pending(&response);
    let review = context(&request).await;
    let code = approve(&request, &review["review"], false).await;
    sqlx::query("UPDATE project_users SET disabled_at=clock_timestamp() WHERE id=$1")
        .bind(member)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(
        json(
            token_exchange(
                &browser,
                client,
                &code,
                WEBSITE_URI,
                &verifier,
                Some(OPAQUE)
            )
            .await,
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid_grant"
    );
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn connector_login_prompt_and_legacy_requests() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
    let resource = post_json(&browser, "/api/project/admin/resources", json!({
        "name":"Files","uri":MCP_URI,"allow_dynamic_registration":true,"allow_dynamic_offline":true,
        "scopes":[{"scope":"files:read","description":"Read files"}],
    }), StatusCode::OK).await;
    status(&browser.json(Method::POST, "/api/project/admin/mcp/access", json!({
        "resource":resource["id"],"scope":"files:read","kind":"member","subject":member,"allow":true,
    }), "").await, StatusCode::NO_CONTENT);
    let registration = post_json(
        &browser,
        "/oauth/register",
        json!({
            "redirect_uris":[WEBSITE_URI],"token_endpoint_auth_method":"none",
        }),
        StatusCode::CREATED,
    )
    .await;
    let client = registration["client_id"].as_str().unwrap();
    let verifier = security::token();
    let decide =
        async |browser: &Browser, pending: &(String, String), review: Value, allow, offline| {
            browser
                .json(
                    Method::POST,
                    "/api/project/mcp/consent",
                    json!({
                        "transaction":pending.0,"review":review,"allow":allow,"offline":offline,
                    }),
                    &pending.1,
                )
                .await
        };
    let context = async |browser: &Browser, pending: &(String, String)| {
        json(mcp_consent_context(browser, pending).await, StatusCode::OK).await
    };
    let mut stale = browser.clone();
    for prompt in ["login", "login consent", "consent login"] {
        let path = authorization_path(
            client,
            WEBSITE_URI,
            &verifier,
            prompt,
            "files:read",
            Some(MCP_URI),
        );
        let request = pending(&stale.get(&path, "").await);
        let review = context(&stale, &request).await;
        assert_eq!(review["status"], "login");
        assert!(review.get("review").is_none());
        status(
            &decide(&stale, &request, Value::Null, true, false).await,
            StatusCode::UNAUTHORIZED,
        );
        if prompt == "login" {
            let denied = json(
                decide(&stale, &request, Value::Null, false, false).await,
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
            continue;
        }
        let proof = security::token();
        let session = sqlx::query_scalar::<_, Uuid>(
            "INSERT INTO project_sessions (project_id,user_id,digest) VALUES ($1,$2,$3) RETURNING id",
        ).bind(project).bind(member).bind(security::digest(&proof)).fetch_one(&db).await.unwrap();
        let fresh = Browser {
            session: format!("{}={proof}", project::COOKIE),
            delivery_session: Some(session),
            ..stale.clone()
        };
        let review = context(&fresh, &request).await;
        assert_eq!(review["status"], "consent");
        assert!(review["review"].is_string());
        status(
            &decide(&stale, &request, review["review"].clone(), true, false).await,
            StatusCode::UNAUTHORIZED,
        );
        let approval = json(
            decide(&fresh, &request, review["review"].clone(), true, false).await,
            StatusCode::OK,
        )
        .await;
        assert!(
            !param(
                &Url::parse(approval["location"].as_str().unwrap()).unwrap(),
                "code"
            )
            .is_empty()
        );
        stale = fresh;
    }

    // A resource-only client routes to MCP when resource is omitted.
    let path = authorization_path(
        client,
        WEBSITE_URI,
        &verifier,
        "",
        "files:read offline_access",
        None,
    );
    let request = pending(&stale.get(&path, "").await);
    sqlx::query("UPDATE mcp_requests SET request=request-'oidc_scopes'-'nonce'-'prompt_login' WHERE digest=$1")
        .bind(security::digest(&request.0)).execute(&db).await.unwrap();
    let review = context(&stale, &request).await;
    assert_eq!(review["status"], "consent");
    assert_eq!(review["oidc_scopes"], json!([]));
    let approval = json(
        decide(&stale, &request, review["review"].clone(), true, true).await,
        StatusCode::OK,
    )
    .await;
    let code = param(
        &Url::parse(approval["location"].as_str().unwrap()).unwrap(),
        "code",
    );
    sqlx::query(
        "UPDATE mcp_codes SET request=request-'oidc_scopes'-'nonce'-'prompt_login' WHERE digest=$1",
    )
    .bind(security::digest(&code))
    .execute(&db)
    .await
    .unwrap();
    let tokens = json(
        token_exchange(&stale, client, &code, WEBSITE_URI, &verifier, None).await,
        StatusCode::OK,
    )
    .await;
    assert!(tokens.get("id_token").is_none());
    sqlx::query("UPDATE mcp_refresh_families SET oidc_scopes=DEFAULT")
        .execute(&db)
        .await
        .unwrap();
    let renew = async |scope| {
        stale
            .form(
                "/oauth/token",
                &[
                    ("grant_type", "refresh_token"),
                    ("client_id", client),
                    ("refresh_token", tokens["refresh_token"].as_str().unwrap()),
                    ("scope", scope),
                ],
            )
            .await
    };
    assert_eq!(
        json(renew("openid files:read").await, StatusCode::BAD_REQUEST).await["error"],
        "invalid_scope"
    );
    let refreshed = json(renew("offline_access").await, StatusCode::OK).await;
    assert_eq!(refreshed["scope"], "files:read");
    assert!(refreshed.get("id_token").is_none());
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn dynamic_registration_scopes_and_disabled_resources() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, _) = oauth_test_project(&db).await;
    let resources = "/api/project/admin/resources";
    let primary = post_json(
        &browser,
        resources,
        json!({
            "name":"Notes","uri":MCP_URI,"access_token_format":"jwt",
            "scopes":[{"scope":"notes:write","description":"Write notes"},
                      {"scope":"notes:read","description":"Read notes"}],
            "allow_dynamic_registration":true
        }),
        StatusCode::OK,
    )
    .await;
    let register = async |scope: Option<&str>, expected| {
        let mut metadata =
            json!({"redirect_uris":[WEBSITE_URI],"token_endpoint_auth_method":"none"});
        if let Some(scope) = scope {
            metadata["scope"] = json!(scope);
        }
        post_json(&browser, "/oauth/register", metadata, expected).await
    };
    for scope in ["notes:read unknown", "notes:read offline_access"] {
        assert_eq!(
            register(Some(scope), StatusCode::BAD_REQUEST).await["error"],
            "invalid_client_metadata"
        );
    }
    let primary_path = format!("{resources}/{}", primary["id"].as_str().unwrap());
    json(
        browser
            .json(
                Method::PATCH,
                &primary_path,
                json!({"revision":primary["revision"],"allow_dynamic_offline":true}),
                "",
            )
            .await,
        StatusCode::OK,
    )
    .await;
    let default = register(None, StatusCode::CREATED).await;
    assert_eq!(default["scope"], "notes:read notes:write offline_access");
    assert_eq!(
        default["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let restricted = register(Some("notes:read"), StatusCode::CREATED).await;
    assert_eq!(restricted["scope"], "notes:read offline_access");
    assert_eq!(
        restricted["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(
        register(Some("offline_access notes:read"), StatusCode::CREATED).await["scope"],
        "notes:read offline_access"
    );
    let verifier = security::token();
    let authorize = |client: &Value| {
        authorization_path(
            client["client_id"].as_str().unwrap(),
            WEBSITE_URI,
            &verifier,
            "",
            "notes:read",
            None,
        )
    };
    let default_path = authorize(&default);
    let restricted_path = authorize(&restricted);
    let other_scopes = json!([{"scope":"notes:write","description":"Write other notes"}]);
    let secondary = post_json(
        &browser,
        resources,
        json!({
            "name":"Other notes","uri":"https://other.example.org/mcp","access_token_format":"jwt",
            "enabled":false,"allow_dynamic_registration":true,"scopes":other_scopes
        }),
        StatusCode::OK,
    )
    .await;
    pending(&browser.get(&default_path, "").await);
    let secondary_path = format!("{resources}/{}", secondary["id"].as_str().unwrap());
    let patch_secondary = async |body| {
        json(
            browser.json(Method::PATCH, &secondary_path, body, "").await,
            StatusCode::OK,
        )
        .await
    };
    let edited = patch_secondary(json!({
        "revision":secondary["revision"],"scopes":other_scopes
    }))
    .await;
    pending(&browser.get(&default_path, "").await);
    let enabled = patch_secondary(json!({"revision":edited["revision"],"enabled":true})).await;
    assert_eq!(
        param(&location(&browser.get(&default_path, "").await), "error"),
        "invalid_target"
    );
    pending(&browser.get(&restricted_path, "").await);
    patch_secondary(json!({"revision":enabled["revision"],"enabled":false})).await;
    pending(&browser.get(&default_path, "").await);

    let grants: Vec<(Uuid, String, bool)> = sqlx::query_as(
        "SELECT a.resource_id,s.scope,a.allow_offline FROM client_resource_access a
         JOIN client_resource_scopes s USING (project_id,client_id,resource_id)
         WHERE a.project_id=$1 AND a.client_id=$2",
    )
    .bind(project)
    .bind(
        restricted["client_id"]
            .as_str()
            .unwrap()
            .parse::<Uuid>()
            .unwrap(),
    )
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(
        grants,
        vec![(
            primary["id"].as_str().unwrap().parse().unwrap(),
            "notes:read".into(),
            true
        )]
    );
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn dynamic_registration_policy_and_cleanup() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
    let register = async |metadata: Value, expected| {
        let response = browser
            .request(
                Method::POST,
                "/oauth/register",
                Some(("application/json", metadata.to_string())),
                "",
                Some("https://inspector.example.org"),
                false,
            )
            .await;
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        if expected == StatusCode::CREATED {
            assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
            assert_eq!(response.headers()[header::PRAGMA], "no-cache");
        }
        json(response, expected).await
    };
    let defaults = json!({"redirect_uris":[WEBSITE_URI],"token_endpoint_auth_method":"none"});
    let mut shared = db.begin().await.unwrap();
    sqlx::query("SELECT id FROM projects WHERE id=$1 FOR SHARE")
        .bind(project)
        .execute(&mut *shared)
        .await
        .unwrap();
    assert_eq!(
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            register(defaults.clone(), StatusCode::FORBIDDEN),
        )
        .await
        .expect("disabled registration should finish while the project is share-locked")["error"],
        "access_denied"
    );
    shared.commit().await.unwrap();
    let discovery = async || {
        json(
            browser
                .get("/.well-known/oauth-authorization-server", "")
                .await,
            StatusCode::OK,
        )
        .await
    };
    assert!(discovery().await.get("registration_endpoint").is_none());

    for (path, method) in [
        ("/.well-known/openid-configuration", "GET"),
        ("/.well-known/oauth-authorization-server", "GET"),
        ("/oauth/jwks", "GET"),
        ("/oauth/register", "POST"),
        ("/oauth/token", "POST"),
        ("/oauth/revoke", "POST"),
    ] {
        let preflight = Request::builder()
            .method(Method::OPTIONS)
            .uri(path)
            .header(header::HOST, LOGIN)
            .header(header::ORIGIN, "https://inspector.example.org")
            .header(header::ACCESS_CONTROL_REQUEST_METHOD, method)
            .header(
                header::ACCESS_CONTROL_REQUEST_HEADERS,
                "authorization, content-type, mcp-protocol-version",
            )
            .body(Body::empty())
            .unwrap();
        let response = browser.router.clone().oneshot(preflight).await.unwrap();
        status(&response, StatusCode::NO_CONTENT);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_METHODS],
            format!("{method}, OPTIONS")
        );
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "authorization, content-type, mcp-protocol-version"
        );
    }
    let resources = "/api/project/admin/resources";
    let a = post_json(&browser, resources, json!({
        "name":"Opaque docs","uri":MCP_URI,
        "scopes":[{"scope":"docs:read","description":"Read docs"},{"scope":"docs:write","description":"Edit docs"}],
        "allow_dynamic_registration":true,"allow_dynamic_offline":true
    }), StatusCode::OK).await;
    assert!(
        !reveal_written_secret(&browser, &a, "mcp-resource")
            .await
            .is_empty()
    );
    let resource_id = a["id"].as_str().unwrap();
    let path = format!("{resources}/{resource_id}");
    let malformed_scopes = [
        "docs:read  offline_access",
        "docs:read\toffline_access",
        "docs:read\noffline_access",
        " docs:read",
        "docs:read ",
    ];
    for scope in malformed_scopes {
        let mut metadata = defaults.clone();
        metadata["scope"] = json!(scope);
        assert_eq!(
            register(metadata, StatusCode::BAD_REQUEST).await["error"],
            "invalid_client_metadata",
            "scope {scope:?}"
        );
    }

    for body in [
        json!({}),
        json!({"redirect_uris":[]}),
        json!({"redirect_uris":"invalid"}),
        json!({"redirect_uris":[WEBSITE_URI,WEBSITE_URI]}),
        json!({"redirect_uris":["http://localhost:6274/callback"]}),
        json!({"redirect_uris":[LOOPBACK]}),
    ] {
        assert_eq!(
            register(body, StatusCode::BAD_REQUEST).await["error"],
            "invalid_redirect_uri"
        );
    }
    for body in [
        json!({"redirect_uris":[WEBSITE_URI],"token_endpoint_auth_method":"private_key_jwt"}),
        json!({"redirect_uris":[WEBSITE_URI],"grant_types":["refresh_token"]}),
        json!({"redirect_uris":[WEBSITE_URI],"grant_types":["authorization_code","client_credentials"]}),
        json!({"redirect_uris":[WEBSITE_URI],"response_types":["token"]}),
        json!({"redirect_uris":[WEBSITE_URI],"client_name":"bad\nname"}),
    ] {
        assert_eq!(
            register(body, StatusCode::BAD_REQUEST).await["error"],
            "invalid_client_metadata"
        );
    }

    for (requested, method) in [
        (None, "client_secret_basic"),
        (Some("client_secret_basic"), "client_secret_basic"),
        (Some("client_secret_post"), "client_secret_post"),
    ] {
        let mut metadata = json!({
            "redirect_uris":[WEBSITE_URI],"client_name":"  ","grant_types":["authorization_code","refresh_token"],
        });
        if let Some(requested) = requested {
            metadata["token_endpoint_auth_method"] = json!(requested);
        }
        let client = register(metadata, StatusCode::CREATED).await;
        assert_eq!(client["client_name"], "MCP Client");
        assert_eq!(client["token_endpoint_auth_method"], method);
        assert_eq!(client["client_secret_expires_at"], 0);
        let id: Uuid = client["client_id"].as_str().unwrap().parse().unwrap();
        let secret = client["client_secret"].as_str().unwrap();
        let response = if method == "client_secret_basic" {
            browser
                .basic_form(
                    "/oauth/token",
                    id,
                    secret,
                    &[("grant_type", "authorization_code")],
                )
                .await
        } else {
            browser
                .form(
                    "/oauth/token",
                    &[
                        ("grant_type", "authorization_code"),
                        ("client_id", client["client_id"].as_str().unwrap()),
                        ("client_secret", secret),
                    ],
                )
                .await
        };
        assert_eq!(
            json(response, StatusCode::BAD_REQUEST).await["error"],
            "invalid_request"
        );
    }

    let existing = async |id: &str| {
        sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(SELECT FROM oauth_clients WHERE project_id=$1 AND id=$2)",
        )
        .bind(project)
        .bind(id.parse::<Uuid>().unwrap())
        .fetch_one(&db)
        .await
        .unwrap()
    };
    let age = async |id: &str| {
        sqlx::query("UPDATE oauth_clients SET created_at=clock_timestamp()-interval '61 minutes' WHERE project_id=$1 AND id=$2")
            .bind(project).bind(id.parse::<Uuid>().unwrap()).execute(&db).await.unwrap();
    };
    let mut offline_only = defaults.clone();
    offline_only["scope"] = json!("offline_access");
    let approved = register(offline_only, StatusCode::CREATED).await;
    let approved_id = approved["client_id"].as_str().unwrap();
    assert_eq!(approved["scope"], "docs:read docs:write offline_access");
    assert_eq!(
        approved["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let unused = register(json!({"redirect_uris":[WEBSITE_URI]}), StatusCode::CREATED).await;
    assert_eq!(
        unused["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    assert_eq!(unused["scope"], "docs:read docs:write offline_access");
    let unused_id = unused["client_id"].as_str().unwrap();
    let mut refresh_enabled = defaults.clone();
    refresh_enabled["grant_types"] = json!(["authorization_code", "refresh_token"]);
    let pending_client = register(refresh_enabled, StatusCode::CREATED).await;
    assert_eq!(
        pending_client["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let pending_id = pending_client["client_id"].as_str().unwrap();
    let mut code_only = defaults.clone();
    code_only["grant_types"] = json!(["authorization_code"]);
    let code_only = register(code_only, StatusCode::CREATED).await;
    let code_only_id = code_only["client_id"].as_str().unwrap();
    assert_eq!(code_only["scope"], "docs:read docs:write offline_access");
    assert_eq!(
        code_only["grant_types"],
        json!(["authorization_code", "refresh_token"])
    );
    let offline_policy = async |id: &str| {
        sqlx::query_as::<_, (bool, bool)>(
            "SELECT c.dynamic_allow_offline,a.allow_offline FROM oauth_clients c
             JOIN client_resource_access a ON (a.project_id,a.client_id)=(c.project_id,c.id)
             WHERE c.project_id=$1 AND c.id=$2 AND a.resource_id=$3",
        )
        .bind(project)
        .bind(id.parse::<Uuid>().unwrap())
        .bind(resource_id.parse::<Uuid>().unwrap())
        .fetch_one(&db)
        .await
        .unwrap()
    };
    assert_eq!(offline_policy(code_only_id).await, (true, true));
    assert_eq!(offline_policy(pending_id).await, (true, true));

    let (unused_revision, unused_secret_revision): (Uuid, Uuid) = sqlx::query_as(
        "SELECT revision,COALESCE(secret_revision,id) FROM oauth_clients WHERE project_id=$1 AND id=$2",
    )
    .bind(project)
    .bind(unused_id.parse::<Uuid>().unwrap())
    .fetch_one(&db)
    .await
    .unwrap();
    let hidden_path = format!("/api/project/admin/applications/{unused_id}");
    for (method, path, body) in [
        (
            Method::PATCH,
            hidden_path.clone(),
            json!({"revision":unused_revision,"name":"Hidden edit"}),
        ),
        (
            Method::DELETE,
            hidden_path.clone(),
            json!({"revision":unused_revision}),
        ),
        (
            Method::POST,
            format!("{hidden_path}/disconnect"),
            json!({"id":Uuid::new_v4(),"kind":"resource"}),
        ),
        (
            Method::POST,
            "/api/project/admin/mcp/offline".into(),
            json!({"id":unused_id,"resource_id":resource_id,"revision":unused_revision,"allowed":false}),
        ),
        (
            Method::POST,
            "/api/project/admin/secrets".into(),
            json!({"id":unused_id,"revision":unused_secret_revision,"kind":"mcp-client","operation":"rotate"}),
        ),
    ] {
        status(
            &browser.json(method, &path, body, "").await,
            StatusCode::NOT_FOUND,
        );
    }

    status(&browser.json(Method::POST, "/api/project/admin/mcp/access", json!({
        "resource":resource_id,"kind":"member","subject":member,"scope":"docs:read","allow":true
    }), "").await, StatusCode::NO_CONTENT);
    let verifier = security::token();
    for scope in malformed_scopes {
        let request = authorization_path(
            approved_id,
            WEBSITE_URI,
            &verifier,
            "",
            scope,
            Some(MCP_URI),
        );
        assert_eq!(
            param(&location(&browser.get(&request, "").await), "error"),
            "invalid_scope",
            "scope {scope:?}"
        );
    }
    let tokens = approve_resource(&browser, approved_id, WEBSITE_URI, &verifier).await;
    assert_eq!(tokens["scope"], "docs:read");
    let renewal = tokens["refresh_token"].as_str().unwrap();
    let refresh_fields = [
        ("grant_type", "refresh_token"),
        ("client_id", approved_id),
        ("refresh_token", renewal),
        ("resource", MCP_URI),
    ];
    for scope in malformed_scopes {
        let mut fields = refresh_fields.to_vec();
        fields.push(("scope", scope));
        assert_eq!(
            json(
                browser.form("/oauth/token", &fields).await,
                StatusCode::BAD_REQUEST
            )
            .await["error"],
            "invalid_scope",
            "scope {scope:?}"
        );
    }
    let refreshed = json(
        browser.form("/oauth/token", &refresh_fields).await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(refreshed["scope"], "docs:read");
    let refresh_token = refreshed["refresh_token"].as_str().unwrap();
    assert_ne!(renewal, refresh_token);
    let app_path = format!("/api/project/admin/applications/{approved_id}");
    let get_client = async || json(browser.get(&app_path, "").await, StatusCode::OK).await;
    let patch = async |path: &str, body, expected| {
        json(browser.json(Method::PATCH, path, body, "").await, expected).await
    };
    let before = get_client().await;
    assert_eq!(
        before["resource_grants"][0]["scopes"],
        json!(["docs:read", "docs:write"])
    );
    patch(&app_path, json!({
        "revision":before["revision"],
        "resource_grants":[{"resource_id":resource_id,"scopes":["docs:read"],"allow_offline":true}],
    }), StatusCode::OK).await;
    let a = patch(&path, json!({
        "revision":a["revision"],"name":"Renamed docs",
        "scopes":[{"scope":"docs:read","description":"Read documents"},{"scope":"docs:write","description":"Edit documents"}],
    }), StatusCode::OK).await;
    let restricted = get_client().await;
    assert_eq!(
        restricted["resource_grants"][0]["scopes"],
        json!(["docs:read"])
    );
    let request = authorization_path(pending_id, WEBSITE_URI, &verifier, "", "docs:read", None);
    let live = pending(&browser.get(&request, "").await);
    for id in [approved_id, unused_id, pending_id] {
        age(id).await;
    }
    prune_expired(&db).await;
    assert!(!existing(unused_id).await);
    assert!(existing(approved_id).await);
    assert!(existing(pending_id).await);

    let stale = register(defaults.clone(), StatusCode::CREATED).await;
    let stale_id = stale["client_id"].as_str().unwrap();
    age(stale_id).await;
    register(defaults.clone(), StatusCode::CREATED).await;
    assert!(!existing(stale_id).await);
    assert!(existing(pending_id).await);

    sqlx::query(
        "INSERT INTO oauth_clients (project_id,id,name,client_type,token_auth_method,revision,oidc_enabled,dynamic)
         SELECT $1,gen_random_uuid(),'Cap fixture','native_public','none',gen_random_uuid(),false,true
         FROM generate_series(1,64)",
    ).bind(project).execute(&db).await.unwrap();
    register(defaults.clone(), StatusCode::TOO_MANY_REQUESTS).await;
    sqlx::query("DELETE FROM oauth_clients WHERE project_id=$1 AND name='Cap fixture'")
        .bind(project)
        .execute(&db)
        .await
        .unwrap();

    let b = post_json(&browser, resources, json!({
        "name":"Second resource","uri":"https://other.example.org/mcp",
        "scopes":[{"scope":"data.read","description":"Read data"}],"allow_dynamic_registration":true,
    }), StatusCode::OK).await;
    let b_path = format!("{resources}/{}", b["id"].as_str().unwrap());
    let other = json(browser.get(&b_path, "").await, StatusCode::OK).await;
    assert_eq!(other["clients"], json!([]));
    assert_eq!(
        param(&location(&browser.get(&request, "").await), "error"),
        "invalid_target"
    );

    assert_eq!(
        patch(
            &path,
            json!({"revision":a["revision"],"jwt_include_email":true}),
            StatusCode::BAD_REQUEST
        )
        .await["error"],
        "invalid_mcp_resource"
    );
    assert_eq!(patch(&path, json!({"revision":a["revision"],"allow_dynamic_registration":false,"allow_dynamic_offline":true}),
        StatusCode::BAD_REQUEST).await["error"], "invalid_mcp_resource");
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mcp_refresh_families")
            .fetch_one(&db)
            .await
            .unwrap(),
        1
    );
    let offline_removed = patch(
        &path,
        json!({"revision":a["revision"],"allow_dynamic_registration":false}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM mcp_refresh_families")
            .fetch_one(&db)
            .await
            .unwrap(),
        0
    );
    let revoked = get_client().await;
    assert_ne!(revoked["revision"], restricted["revision"]);
    assert_eq!(revoked["resource_grants"][0]["allow_offline"], false);
    let refresh = browser
        .form(
            "/oauth/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", approved_id),
                ("refresh_token", refresh_token),
            ],
        )
        .await;
    assert_eq!(
        json(refresh, StatusCode::BAD_REQUEST).await["error"],
        "invalid_grant"
    );
    status(
        &mcp_consent_context(&browser, &live).await,
        StatusCode::BAD_REQUEST,
    );
    let first = json(browser.get(&path, "").await, StatusCode::OK).await;
    assert_eq!(first["allow_dynamic_offline"], false);
    assert_eq!(first["clients"].as_array().unwrap().len(), 1);
    assert_eq!(first["clients"][0]["id"], approved_id);
    let reopened = patch(
        &path,
        json!({"revision":offline_removed["revision"],"allow_dynamic_registration":true}),
        StatusCode::OK,
    )
    .await;
    let offline_enabled = patch(
        &path,
        json!({"revision":reopened["revision"],"allow_dynamic_offline":true}),
        StatusCode::OK,
    )
    .await;
    assert_eq!(
        get_client().await["resource_grants"][0]["allow_offline"],
        false
    );
    assert_eq!(offline_policy(pending_id).await, (true, true));
    assert_eq!(offline_policy(code_only_id).await, (true, true));
    let offline_request = authorization_path(
        code_only_id,
        WEBSITE_URI,
        &verifier,
        "",
        "docs:read offline_access",
        Some(MCP_URI),
    );
    assert_eq!(
        location(&browser.get(&offline_request, "").await).path(),
        "/consent"
    );
    patch(
        &path,
        json!({"revision":offline_enabled["revision"],"allow_dynamic_registration":false}),
        StatusCode::OK,
    )
    .await;
    patch(
        &b_path,
        json!({"revision":b["revision"],"allow_dynamic_registration":false}),
        StatusCode::OK,
    )
    .await;
    assert!(discovery().await.get("registration_endpoint").is_none());
    assert_eq!(
        register(defaults, StatusCode::FORBIDDEN).await["error"],
        "access_denied"
    );
    for table in ["website_grants", "website_group_grants"] {
        let mut lock = db.begin().await.unwrap();
        sqlx::query(&format!("LOCK TABLE {table} IN ACCESS SHARE MODE"))
            .execute(&mut *lock)
            .await
            .unwrap();
        let result = tokio::time::timeout(Duration::from_secs(5), runtime_recovery::revoke(&db))
            .await
            .expect("runtime recovery should fail immediately when a grant table is locked");
        assert!(matches!(
            result,
            Err(Error(_, "runtime_revocation_lock_busy"))
        ));
        lock.commit().await.unwrap();
    }
    assert_eq!(
        runtime_recovery::revoke(&db).await.unwrap()["changed"],
        true
    );
    assert!(existing(approved_id).await);
    assert!(!existing(pending_id).await);
    assert_eq!(
        runtime_recovery::revoke(&db).await.unwrap()["changed"],
        false
    );
    drop_test_schema(control, db, schema).await;
}

mod mcp_access_batch {
    use super::*;

    const ACCESS: &str = "/api/project/admin/mcp/access";
    const RESOURCES: &str = "/api/project/admin/resources";

    fn definitions(scopes: &[&str]) -> Vec<Value> {
        scopes
            .iter()
            .map(|scope| json!({"scope":scope,"description":scope}))
            .collect()
    }

    async fn resource(browser: &Browser, name: &str) -> Value {
        json(
            browser
                .json(
                    Method::POST,
                    RESOURCES,
                    json!({
                        "name":name,"uri":format!("https://{name}.example.org/mcp"),
                        "scopes":definitions(&["a","b","c","d","e"])
                    }),
                    "",
                )
                .await,
            StatusCode::OK,
        )
        .await
    }

    fn replacement(resource: &Value, kind: &str, subject: Uuid, scopes: &[&str]) -> Value {
        json!({"resource":resource["id"],"kind":kind,"subject":subject,"scopes":scopes})
    }

    async fn save(browser: &Browser, input: Value) -> Response {
        browser.json(Method::POST, ACCESS, input, "").await
    }

    async fn replace(
        browser: &Browser,
        resource: &Value,
        kind: &str,
        subject: Uuid,
        scopes: &[&str],
    ) {
        status(
            &save(browser, replacement(resource, kind, subject, scopes)).await,
            StatusCode::NO_CONTENT,
        );
    }

    async fn group(db: &PgPool, project: Uuid, id: Uuid, name: &str) {
        sqlx::query("INSERT INTO project_groups (project_id,id,name) VALUES ($1,$2,$3)")
            .bind(project)
            .bind(id)
            .bind(name)
            .execute(db)
            .await
            .unwrap();
    }

    async fn assignments(db: &PgPool, resource: &Value, kind: &str, subject: Uuid) -> Vec<String> {
        let resource: Uuid = resource["id"].as_str().unwrap().parse().unwrap();
        let (table, column) = match kind {
            "member" => ("mcp_user_scopes", "user_id"),
            "group" => ("mcp_group_scopes", "group_id"),
            _ => panic!("unexpected source kind {kind}"),
        };
        sqlx::query_scalar(&format!(
            "SELECT scope FROM {table} WHERE resource_id=$1 AND {column}=$2 ORDER BY scope"
        ))
        .bind(resource)
        .bind(subject)
        .fetch_all(db)
        .await
        .unwrap()
    }

    async fn events(db: &PgPool, project: Uuid) -> Vec<Value> {
        sqlx::query_scalar(
            "SELECT jsonb_build_object('action',action,'actor',actor_id,'kind',actor_kind,
                    'label',actor_label,'correlation',correlation_id,'details',scope_change)
             FROM audit_events WHERE project_id=$1 AND scope_change IS NOT NULL
             ORDER BY created_at,ctid",
        )
        .bind(project)
        .fetch_all(db)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn replaces_direct_sources_with_ordered_audits_and_preserves_other_assignments() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (browser, project, actor) = oauth_test_project(&db).await;
        let primary = resource(&browser, "primary").await;
        let secondary = resource(&browser, "secondary").await;
        let other_group = Uuid::new_v4();
        group(&db, project, actor, "Same ID as the member").await;
        group(&db, project, other_group, "Other group").await;
        replace(&browser, &primary, "group", other_group, &["a"]).await;
        for kind in ["member", "group"] {
            replace(&browser, &primary, kind, actor, &["a", "b"]).await;
            replace(&browser, &secondary, kind, actor, &["a"]).await;
        }

        for (kind, other_kind) in [("member", "group"), ("group", "member")] {
            let untouched = assignments(&db, &primary, other_kind, actor).await;
            let before = events(&db, project).await.len();
            replace(&browser, &primary, kind, actor, &["c", "b", "c"]).await;
            assert_eq!(assignments(&db, &primary, kind, actor).await, ["b", "c"]);

            let rows = events(&db, project).await;
            let changed = &rows[before..];
            assert_eq!(changed.len(), 2);
            assert!(changed[0]["correlation"].is_string());
            assert_eq!(changed[0]["correlation"], changed[1]["correlation"]);
            for (event, (action, scope)) in changed
                .iter()
                .zip([("mcp.scope_removed", "a"), ("mcp.scope_assigned", "c")])
            {
                assert_eq!(
                    event,
                    &json!({
                        "action":action,"actor":actor,"kind":"project","label":MEMBER,
                        "correlation":changed[0]["correlation"],
                        "details":{"resource":primary["id"],"kind":kind,"subject":actor,"scope":scope}
                    })
                );
            }

            replace(&browser, &primary, kind, actor, &["b", "c"]).await;
            assert_eq!(events(&db, project).await, rows);

            for (allow, expected) in [(true, &["b", "c", "d"][..]), (false, &["b", "c"][..])] {
                status(
                    &save(&browser, json!({
                        "resource":primary["id"],"kind":kind,"subject":actor,"scope":"d","allow":allow
                    })).await,
                    StatusCode::NO_CONTENT,
                );
                assert_eq!(assignments(&db, &primary, kind, actor).await, expected);
            }
            replace(&browser, &primary, kind, actor, &[]).await;
            assert!(assignments(&db, &primary, kind, actor).await.is_empty());
            let cleared = events(&db, project).await;
            let removed = &cleared[cleared.len() - 2..];
            assert_eq!(removed[0]["details"]["scope"], "b");
            assert_eq!(removed[1]["details"]["scope"], "c");
            assert_eq!(removed[0]["correlation"], removed[1]["correlation"]);
            replace(&browser, &primary, kind, actor, &[]).await;
            assert_eq!(events(&db, project).await, cleared);
            assert_eq!(
                assignments(&db, &primary, other_kind, actor).await,
                untouched
            );
            assert_eq!(assignments(&db, &secondary, kind, actor).await, ["a"]);
            assert_eq!(
                assignments(&db, &primary, "group", other_group).await,
                ["a"]
            );
        }

        sqlx::query("UPDATE api_resources SET enabled=false WHERE project_id=$1")
            .bind(project)
            .execute(&db)
            .await
            .unwrap();
        let disabled: Uuid = sqlx::query_scalar(
            "INSERT INTO project_users (project_id,id,email,password_hash,disabled_at)
             VALUES ($1,gen_random_uuid(),'disabled@example.org','unused',clock_timestamp())
             RETURNING id",
        )
        .bind(project)
        .fetch_one(&db)
        .await
        .unwrap();
        replace(&browser, &primary, "member", disabled, &["a"]).await;
        assert_eq!(assignments(&db, &primary, "member", disabled).await, ["a"]);
        drop_test_schema(control, db, schema).await;
    }

    #[tokio::test]
    async fn rejects_invalid_and_unauthorized_writes_and_narrows_consent() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (browser, project, actor) = oauth_test_project(&db).await;
        let primary = resource(&browser, "consent").await;
        let resource_id: Uuid = primary["id"].as_str().unwrap().parse().unwrap();
        let group_id = Uuid::new_v4();
        group(&db, project, group_id, "Inherited").await;
        sqlx::query("INSERT INTO group_members (project_id,group_id,user_id) VALUES ($1,$2,$3)")
            .bind(project)
            .bind(group_id)
            .bind(actor)
            .execute(&db)
            .await
            .unwrap();
        replace(&browser, &primary, "group", group_id, &["b"]).await;
        replace(&browser, &primary, "member", actor, &["a", "b", "c"]).await;

        let client = json(browser.json(Method::POST, "/api/project/admin/applications", json!({
            "name":"Consent client","oidc_enabled":false,"token_auth_method":"client_secret_post",
            "redirect_uris":[WEBSITE_URI],"resource_grants":[{
                "resource_id":resource_id,"scopes":["a","b","c","d","e"],"allow_offline":true
            }]
        }), "").await, StatusCode::OK).await;
        let client_id: Uuid = client["id"].as_str().unwrap().parse().unwrap();
        let grant: Uuid = sqlx::query_scalar(
            "INSERT INTO mcp_grants (project_id,id,user_id,client_id,resource_id,scopes)
             VALUES ($1,gen_random_uuid(),$2,$3,$4,ARRAY['a','b','c']) RETURNING id",
        )
        .bind(project)
        .bind(actor)
        .bind(client_id)
        .bind(resource_id)
        .fetch_one(&db)
        .await
        .unwrap();
        let xmin = async || -> String {
            sqlx::query_scalar("SELECT xmin::text FROM mcp_grants WHERE id=$1")
                .bind(grant)
                .fetch_one(&db)
                .await
                .unwrap()
        };
        let consent = async || -> Option<Vec<String>> {
            sqlx::query_scalar("SELECT scopes FROM mcp_grants WHERE project_id=$1 AND id=$2")
                .bind(project)
                .bind(grant)
                .fetch_optional(&db)
                .await
                .unwrap()
        };
        let before = events(&db, project).await;
        let audit_count = async || -> i64 {
            sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE project_id=$1")
                .bind(project)
                .fetch_one(&db)
                .await
                .unwrap()
        };
        let original_audit_count = audit_count().await;
        let original_consent = consent().await;
        let body = |fields: Value| {
            let mut body = json!({"resource":resource_id,"kind":"member","subject":actor});
            body.as_object_mut()
                .unwrap()
                .extend(fields.as_object().unwrap().clone());
            body
        };
        for fields in [
            json!({"scopes":[],"allow":false}),
            json!({"scope":"a","scopes":["a"]}),
            json!({"scope":"a","allow":true,"scopes":[]}),
            json!({"scope":"a"}),
            json!({"allow":false}),
            json!({}),
            json!({"scope":null,"allow":true}),
            json!({"scope":"a","allow":null}),
            json!({"scopes":null}),
            json!({"scopes":[],"allow":null}),
            json!({"scopes":[null]}),
            json!({"scopes":[42]}),
            json!({"scopes":"a"}),
            json!({"scope":42,"allow":false}),
            json!({"scope":"a","allow":"false"}),
        ] {
            status(
                &save(&browser, body(fields)).await,
                StatusCode::UNPROCESSABLE_ENTITY,
            );
        }

        for input in [
            json!([resource_id, "member", actor, "d", true]).to_string(),
            json!([resource_id, "member", actor, "d", true, []]).to_string(),
            json!(null).to_string(),
            json!(true).to_string(),
            json!(42).to_string(),
            json!("invalid").to_string(),
            format!(
                r#"{{"resource":"{resource_id}","kind":"member","subject":"{actor}","scopes":["d"],"scopes":[]}}"#
            ),
        ] {
            let response = browser
                .request(
                    Method::POST,
                    ACCESS,
                    Some(("application/json", input)),
                    "",
                    Some(&format!("https://{}", browser.host)),
                    true,
                )
                .await;
            status(&response, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(
                assignments(&db, &primary, "member", actor).await,
                ["a", "b", "c"]
            );
            assert_eq!(consent().await, original_consent);
            assert_eq!(audit_count().await, original_audit_count);
        }

        for fields in [
            json!({"scopes":["b","unknown"]}),
            json!({"scopes":["b","A"]}),
            json!({"scopes":["b"," a"]}),
            json!({"scope":"unknown","allow":false}),
        ] {
            assert_eq!(
                json(save(&browser, body(fields)).await, StatusCode::NOT_FOUND).await["error"],
                "not_found"
            );
        }

        let foreign_project: Uuid = sqlx::query_scalar(
            "INSERT INTO projects (id,name,host,state,issuer,probe,activated_at)
             VALUES (gen_random_uuid(),'Foreign','foreign.example.org','active',
                     'https://foreign.example.org','',clock_timestamp()) RETURNING id",
        )
        .fetch_one(&db)
        .await
        .unwrap();
        let foreign_group = Uuid::new_v4();
        group(&db, foreign_project, foreign_group, "Foreign group").await;
        let foreign_resource: Uuid = sqlx::query_scalar(
            "INSERT INTO api_resources (project_id,id,name,uri,access_token_format,revision)
             VALUES ($1,gen_random_uuid(),'Foreign','https://foreign.example.org/mcp','jwt',gen_random_uuid())
             RETURNING id",
        )
        .bind(foreign_project)
        .fetch_one(&db)
        .await
        .unwrap();
        let foreign_member: Uuid = sqlx::query_scalar(
            "INSERT INTO project_users (project_id,id,email,password_hash)
             VALUES ($1,gen_random_uuid(),'member@foreign.example.org','unused') RETURNING id",
        )
        .bind(foreign_project)
        .fetch_one(&db)
        .await
        .unwrap();

        for input in [
            replacement(&json!({"id":Uuid::new_v4()}), "member", actor, &[]),
            replacement(&json!({"id":foreign_resource}), "member", actor, &[]),
            replacement(&primary, "member", Uuid::new_v4(), &[]),
            replacement(&primary, "group", Uuid::new_v4(), &[]),
            replacement(&primary, "group", foreign_group, &[]),
            replacement(&primary, "member", foreign_member, &[]),
        ] {
            assert_eq!(
                json(save(&browser, input).await, StatusCode::NOT_FOUND).await["error"],
                "not_found"
            );
        }

        let mut signed_out = browser.clone();
        signed_out.session.clear();
        signed_out.delivery_session = None;
        let mut wrong_session = browser.clone();
        wrong_session.delivery_session = Some(Uuid::new_v4());
        let clear = replacement(&primary, "member", actor, &[]);
        for (requester, code, error) in [
            (
                &signed_out,
                StatusCode::UNAUTHORIZED,
                "authentication_required",
            ),
            (
                &wrong_session,
                StatusCode::CONFLICT,
                "security_session_changed",
            ),
        ] {
            assert_eq!(
                json(save(requester, clear.clone()).await, code).await["error"],
                error
            );
        }
        let session = browser.delivery_session.unwrap();
        sqlx::query("UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id=$1")
            .bind(session).execute(&db).await.unwrap();
        assert_eq!(
            json(save(&browser, clear.clone()).await, StatusCode::BAD_REQUEST).await["error"],
            "recent_login_required"
        );
        sqlx::query("UPDATE project_sessions SET authenticated_at=clock_timestamp() WHERE id=$1")
            .bind(session)
            .execute(&db)
            .await
            .unwrap();
        let set_role = async |role: &str| {
            sqlx::query("UPDATE project_users SET role=$1 WHERE project_id=$2 AND id=$3")
                .bind(role)
                .bind(project)
                .bind(actor)
                .execute(&db)
                .await
                .unwrap();
        };
        set_role("member").await;
        assert_eq!(
            json(save(&browser, clear).await, StatusCode::FORBIDDEN).await["error"],
            "access_denied"
        );
        set_role("admin").await;
        assert_eq!(audit_count().await, original_audit_count);
        assert_eq!(events(&db, project).await, before);
        assert_eq!(
            assignments(&db, &primary, "member", actor).await,
            ["a", "b", "c"]
        );
        assert_eq!(consent().await, original_consent);

        replace(&browser, &primary, "member", actor, &["e", "d"]).await;
        assert_eq!(
            assignments(&db, &primary, "member", actor).await,
            ["d", "e"]
        );
        assert_eq!(consent().await.unwrap(), ["b"]);
        let rows = events(&db, project).await;
        let changed: Vec<_> = rows[before.len()..]
            .iter()
            .map(|event| {
                (
                    event["action"].as_str().unwrap(),
                    event["details"]["scope"].as_str().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            changed,
            [
                ("mcp.scope_removed", "a"),
                ("mcp.scope_removed", "b"),
                ("mcp.scope_removed", "c"),
                ("mcp.scope_assigned", "d"),
                ("mcp.scope_assigned", "e"),
            ]
        );
        let retained_xmin = xmin().await;
        let mut tx = db.begin().await.unwrap();
        sqlx::query("SELECT id FROM projects WHERE id=$1 FOR UPDATE")
            .bind(project)
            .execute(&mut *tx)
            .await
            .unwrap();
        mcp::narrow(
            &mut tx,
            project,
            mcp::NarrowTarget::Users {
                ids: &[],
                resource: Some(resource_id),
            },
        )
        .await
        .unwrap();
        mcp::narrow(
            &mut tx,
            project,
            mcp::NarrowTarget::Resource(Uuid::new_v4()),
        )
        .await
        .unwrap();
        tx.commit().await.unwrap();
        assert_eq!(xmin().await, retained_xmin);
        replace(&browser, &primary, "member", actor, &["a", "d", "e"]).await;
        assert_eq!(consent().await.unwrap(), ["b"]);
        replace(&browser, &primary, "member", actor, &[]).await;
        assert_eq!(consent().await.unwrap(), ["b"]);
        assert_eq!(xmin().await, retained_xmin);
        replace(&browser, &primary, "group", group_id, &[]).await;
        assert_eq!(consent().await, None);
        drop_test_schema(control, db, schema).await;
    }

    #[tokio::test]
    async fn serializes_replacements_and_races_with_deletion() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (browser, project, actor) = oauth_test_project(&db).await;
        let primary = resource(&browser, "concurrent").await;
        let timeout = std::time::Duration::from_secs(15);
        let (first, second) = tokio::time::timeout(timeout, async {
            tokio::join!(
                save(
                    &browser,
                    replacement(&primary, "member", actor, &["a", "b"])
                ),
                save(
                    &browser,
                    replacement(&primary, "member", actor, &["c", "d"])
                ),
            )
        })
        .await
        .unwrap();
        status(&first, StatusCode::NO_CONTENT);
        status(&second, StatusCode::NO_CONTENT);
        let winner = assignments(&db, &primary, "member", actor).await;
        assert!(winner == ["a", "b"] || winner == ["c", "d"], "{winner:?}");
        assert_eq!(events(&db, project).await.len(), 6);

        let group_id = Uuid::new_v4();
        group(&db, project, group_id, "Racing group").await;
        let scope_resource = resource(&browser, "scope-race").await;
        let group_resource = resource(&browser, "group-race").await;
        let primary_path = format!("{RESOURCES}/{}", primary["id"].as_str().unwrap());
        let scope_path = format!("{RESOURCES}/{}", scope_resource["id"].as_str().unwrap());
        let group_path = format!("/api/project/admin/groups/{group_id}/delete");
        for (resource, kind, subject, method, path, input, deletion_status, surviving) in [
            (
                &primary,
                "member",
                actor,
                Method::DELETE,
                primary_path,
                json!({"revision":primary["revision"]}),
                StatusCode::NO_CONTENT,
                &[][..],
            ),
            (
                &scope_resource,
                "member",
                actor,
                Method::PATCH,
                scope_path,
                json!({"revision":scope_resource["revision"],"scopes":definitions(&["b"])}),
                StatusCode::OK,
                &["b"][..],
            ),
            (
                &group_resource,
                "group",
                group_id,
                Method::POST,
                group_path,
                json!({}),
                StatusCode::NO_CONTENT,
                &[][..],
            ),
        ] {
            let (saved, deleted) = tokio::time::timeout(timeout, async {
                tokio::join!(
                    save(&browser, replacement(resource, kind, subject, &["a", "b"])),
                    browser.json(method, &path, input, ""),
                )
            })
            .await
            .unwrap();
            status(&deleted, deletion_status);
            let expected = match saved.status() {
                StatusCode::NO_CONTENT => surviving,
                StatusCode::NOT_FOUND => {
                    assert_eq!(
                        json(saved, StatusCode::NOT_FOUND).await["error"],
                        "not_found"
                    );
                    &[]
                }
                code => panic!("unexpected replacement status {code}"),
            };
            assert_eq!(assignments(&db, resource, kind, subject).await, expected);
        }
        drop_test_schema(control, db, schema).await;
    }
}

#[tokio::test]
async fn migration_0030_repairs_secret_revisions_and_legacy_secrets_can_be_rotated() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    migrate_through(&db, 29).await;
    let (project, _, proof, session) = seed_oauth_test_project(&db).await;
    let saved = Uuid::new_v4();
    let legacy = Uuid::new_v4();
    let native = Uuid::new_v4();
    let resource = Uuid::new_v4();
    let revision = Uuid::new_v4();
    let digest = security::digest("legacy-secret");

    sqlx::query(
        "INSERT INTO oauth_clients (project_id,id,name,client_type,token_auth_method,
         secret_digest,secret_revision,revision,oidc_enabled)
         VALUES ($1,$2,'Preserved','confidential_web','client_secret_basic',$6,$5,gen_random_uuid(),true),
                ($1,$3,'Fallback','confidential_web','client_secret_basic',$6,NULL,gen_random_uuid(),true),
                ($1,$4,'Native','native_public','none',NULL,$5,gen_random_uuid(),true)",
    )
    .bind(project)
    .bind(saved)
    .bind(legacy)
    .bind(native)
    .bind(revision)
    .bind(&digest)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO api_resources (project_id,id,name,uri,revision,secret_digest)
         VALUES ($1,$2,'Legacy resource',$3,gen_random_uuid(),$4)",
    )
    .bind(project)
    .bind(resource)
    .bind(MCP_URI)
    .bind(&digest)
    .execute(&db)
    .await
    .unwrap();

    MIGRATOR.run(&db).await.unwrap();
    let browser = oauth_test_browser(oauth_test_app(&db).await, proof, session, None);

    for (table, id, expected) in [
        ("oauth_clients", saved, Some(revision)),
        ("oauth_clients", legacy, Some(legacy)),
        ("oauth_clients", native, None),
        ("api_resources", resource, Some(resource)),
    ] {
        let (actual, sealed): (Option<Uuid>, bool) = sqlx::query_as(&format!(
            "SELECT secret_revision,secret_envelope IS NOT NULL FROM {table}
             WHERE project_id=$1 AND id=$2"
        ))
        .bind(project)
        .bind(id)
        .fetch_one(&db)
        .await
        .unwrap();
        assert_eq!((actual, sealed), (expected, false));
    }

    for (id, revision, kind) in [
        (legacy, legacy, "website"),
        (resource, resource, "mcp-resource"),
    ] {
        for (requested, error) in [
            (Uuid::new_v4(), "secret_rotation_changed"),
            (revision, "secret_not_retrievable"),
        ] {
            let response = post_json(
                &browser,
                REVEAL_SECRET,
                json!({
                    "id":id,"kind":kind,"revision":requested
                }),
                StatusCode::CONFLICT,
            )
            .await;
            assert_eq!(response["error"], error);
        }
        let rotated = post_json(
            &browser,
            CHANGE_SECRET,
            json!({
                "id":id,"kind":kind,"revision":revision,"operation":"rotate"
            }),
            StatusCode::OK,
        )
        .await;
        assert_ne!(rotated["secret_revision"], json!(revision));
        assert!(rotated["previous_secret_expires_at"].is_string());
        let secret = reveal_written_secret(&browser, &rotated, kind).await;
        let replaced = post_json(
            &browser,
            CHANGE_SECRET,
            json!({
                "id":id,"kind":kind,"revision":rotated["secret_revision"],"operation":"replace_new"
            }),
            StatusCode::OK,
        )
        .await;
        assert_eq!(
            replaced["previous_secret_expires_at"],
            rotated["previous_secret_expires_at"]
        );
        assert_ne!(
            reveal_written_secret(&browser, &replaced, kind).await,
            secret
        );
        for _ in 0..2 {
            status(&browser.json(Method::POST, CHANGE_SECRET, json!({
                "id":id,"kind":kind,"revision":replaced["secret_revision"],"operation":"revoke_previous"
            }), "").await, StatusCode::NO_CONTENT);
        }
    }
    drop_test_schema(control, db, schema).await;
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

#[tokio::test]
async fn reveal_requires_recent_bound_admin_session_and_audits_each_success() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
    let (client, resource) = create_revealable_pair(&browser).await;
    let request = json!({"id":client["id"],"revision":client["secret_revision"],"kind":"website"});
    let mut modified = browser.clone();
    for delivery in [None, Some(Uuid::new_v4())] {
        modified.delivery_session = delivery;
        assert_eq!(
            post_json(
                &modified,
                REVEAL_SECRET,
                request.clone(),
                StatusCode::CONFLICT
            )
            .await["error"],
            "security_session_changed"
        );
    }
    modified.session.clear();
    modified.delivery_session = None;
    assert_eq!(
        post_json(
            &modified,
            REVEAL_SECRET,
            request.clone(),
            StatusCode::UNAUTHORIZED
        )
        .await["error"],
        "authentication_required"
    );

    for (role, status, error) in [
        ("member", StatusCode::FORBIDDEN, "access_denied"),
        ("admin", StatusCode::BAD_REQUEST, "recent_login_required"),
    ] {
        sqlx::query("UPDATE project_users SET role=$3 WHERE project_id=$1 AND id=$2")
            .bind(project)
            .bind(member)
            .bind(role)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("UPDATE project_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes' WHERE id=$1")
            .bind(browser.delivery_session.unwrap()).execute(&db).await.unwrap();
        assert_eq!(
            post_json(&browser, REVEAL_SECRET, request.clone(), status).await["error"],
            error
        );
    }
    sqlx::query("UPDATE project_sessions SET authenticated_at=clock_timestamp() WHERE id=$1")
        .bind(browser.delivery_session.unwrap())
        .execute(&db)
        .await
        .unwrap();
    for (write, action) in [
        (&client, "application.secret_revealed"),
        (&resource, "resource.secret_revealed"),
    ] {
        let kind = write["kind"].as_str().unwrap();
        let secret = reveal_written_secret(&browser, write, kind).await;
        assert!(!secret.is_empty());
        let targets: Vec<String> =
            sqlx::query_scalar("SELECT target FROM audit_events WHERE project_id=$1 AND action=$2")
                .bind(project)
                .bind(action)
                .fetch_all(&db)
                .await
                .unwrap();
        assert_eq!(targets, [write["id"].as_str().unwrap()]);
    }
    drop_test_schema(control, db, schema).await;
}

#[test]
fn secret_envelope_authenticates_every_aad_component() {
    use security::{SecretContext, SecretPurpose, open_secret, seal_secret};
    let ctx = SecretContext {
        purpose: SecretPurpose::OAuthClient,
        project: Uuid::new_v4(),
        id: Uuid::new_v4(),
        revision: Uuid::new_v4(),
    };
    let envelope = seal_secret(&TEST_KEK, 1, ctx, b"credential").unwrap();
    let aad = format!(
        "signstead:oauth-client-secret:v1:{}:{}:{}",
        ctx.project, ctx.id, ctx.revision
    );
    assert_eq!(
        security::open(&TEST_KEK, aad.as_bytes(), &envelope).unwrap(),
        b"credential"
    );
    for (version, context, bytes) in [
        (2, ctx, envelope.as_slice()),
        (
            1,
            SecretContext {
                purpose: SecretPurpose::ApiResource,
                ..ctx
            },
            envelope.as_slice(),
        ),
        (
            1,
            SecretContext {
                project: Uuid::new_v4(),
                ..ctx
            },
            envelope.as_slice(),
        ),
        (
            1,
            SecretContext {
                id: Uuid::new_v4(),
                ..ctx
            },
            envelope.as_slice(),
        ),
        (
            1,
            SecretContext {
                revision: Uuid::new_v4(),
                ..ctx
            },
            envelope.as_slice(),
        ),
        (1, ctx, &envelope[..11]),
    ] {
        let Err(Error(status, code)) = open_secret(&TEST_KEK, version, context, bytes) else {
            panic!("tampered envelope authenticated");
        };
        assert_eq!(
            (status, code),
            (StatusCode::CONFLICT, "kek_envelope_authentication_failed")
        );
    }
}

#[tokio::test]
async fn dynamic_confidential_clients_cannot_use_admin_secret_operations() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, _) = oauth_test_project(&db).await;
    post_json(
        &browser,
        "/api/project/admin/resources",
        json!({
            "name":"Dynamic resource","uri":MCP_URI,"allow_dynamic_registration":true,
            "scopes":[{"scope":"data.read","description":"Read data"}]
        }),
        StatusCode::OK,
    )
    .await;
    let registration = json(
        browser
            .request(
                Method::POST,
                "/oauth/register",
                Some((
                    "application/json",
                    json!({"redirect_uris":[WEBSITE_URI]}).to_string(),
                )),
                "",
                Some("https://inspector.example.org"),
                false,
            )
            .await,
        StatusCode::CREATED,
    )
    .await;
    let id: Uuid = registration["client_id"].as_str().unwrap().parse().unwrap();
    let (revision, digest, unsealed, approved): (Uuid, Vec<u8>, bool, bool) = sqlx::query_as(
        "SELECT secret_revision,secret_digest,secret_envelope IS NULL AND secret_kek_version IS NULL,
         dynamic_approved FROM oauth_clients WHERE project_id=$1 AND id=$2"
    ).bind(project).bind(id).fetch_one(&db).await.unwrap();
    assert!(unsealed);
    assert!(!approved);
    assert_eq!(
        digest,
        security::digest(registration["client_secret"].as_str().unwrap())
    );
    for approved in [false, true] {
        sqlx::query("UPDATE oauth_clients SET dynamic_approved=$3 WHERE project_id=$1 AND id=$2")
            .bind(project)
            .bind(id)
            .bind(approved)
            .execute(&db)
            .await
            .unwrap();
        let mut request = json!({"id":id,"revision":revision,"kind":"mcp-client"});
        assert_eq!(
            post_json(
                &browser,
                REVEAL_SECRET,
                request.clone(),
                StatusCode::NOT_FOUND
            )
            .await["error"],
            "not_found"
        );
        for operation in ["rotate", "replace_new", "revoke_previous"] {
            request["operation"] = json!(operation);
            assert_eq!(
                post_json(
                    &browser,
                    CHANGE_SECRET,
                    request.clone(),
                    StatusCode::NOT_FOUND
                )
                .await["error"],
                "not_found"
            );
        }
    }
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn kek_initialize_waits_for_scope_removal_on_an_active_project() {
    kek_initialize_during_scope_removal(true).await;
}

#[tokio::test]
async fn steady_state_kek_reads_finish_during_scope_removal() {
    kek_initialize_during_scope_removal(false).await;
}

async fn kek_initialize_during_scope_removal(bootstrap: bool) {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, _) = oauth_test_project(&db).await;
    let resources = "/api/project/admin/resources";
    let resource = post_json(&browser, resources, json!({
        "name":"Opaque resource","uri":MCP_URI,
        "scopes":[{"scope":"data.read","description":"Read data"},{"scope":"data.write","description":"Write data"}]
    }), StatusCode::OK).await;
    let client = post_json(&browser, "/api/project/admin/applications", json!({
        "name":"Confidential client","oidc_enabled":false,"redirect_uris":[WEBSITE_URI],
        "resource_grants":[{"resource_id":resource["id"],"scopes":["data.read","data.write"],"allow_offline":false}]
    }), StatusCode::OK).await;
    let (no_domain, sealed_client, sealed_resource): (bool, bool, bool) = sqlx::query_as(
        "SELECT p.domain_txt_envelope IS NULL,c.secret_envelope IS NOT NULL,r.secret_envelope IS NOT NULL
         FROM projects p JOIN oauth_clients c ON c.project_id=p.id
         JOIN api_resources r ON r.project_id=p.id WHERE p.id=$1 AND p.state='active'",
    )
    .bind(project)
    .fetch_one(&db)
    .await
    .unwrap();
    assert!(no_domain && sealed_client && sealed_resource);

    let keys = kek::Keyring::test_only(TEST_KEK);
    let decoy = kek::initialize(&db, &keys).await.unwrap();
    if bootstrap {
        sqlx::query("UPDATE kek_policy SET passkey_decoy_envelope=NULL WHERE singleton")
            .execute(&db)
            .await
            .unwrap();
        for (keys, expected) in [
            (kek::Keyring::test_only([0; 32]), "kek_version_key_mismatch"),
            (kek::Keyring::test_versions([]), "kek_version_unavailable"),
        ] {
            assert_eq!(kek::initialize(&db, &keys).await.unwrap_err().1, expected);
        }
    }

    // Pause the scope edit at the resource update, before it updates the affected client.
    sqlx::raw_sql(
        "CREATE FUNCTION pause_resource_update() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock(701030); RETURN NEW; END $$;
         CREATE TRIGGER pause_resource_update BEFORE UPDATE ON api_resources
           FOR EACH ROW EXECUTE FUNCTION pause_resource_update();",
    )
    .execute(&db)
    .await
    .unwrap();
    let mut gate = control.acquire().await.unwrap().detach();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_lock(701030)")
        .fetch_one(&mut gate)
        .await
        .unwrap();
    let update = tokio::spawn(async move {
        browser.json(Method::PATCH, &format!("{resources}/{}", resource["id"].as_str().unwrap()), json!({
            "revision":resource["revision"],"scopes":[{"scope":"data.read","description":"Read data"}]
        }), "").await
    });
    let (writer_pid, _, writer_query) = blocked_backend(&db, gate_pid).await;
    assert!(
        writer_query.contains("UPDATE api_resources"),
        "{writer_query}"
    );
    if bootstrap {
        let initialize = tokio::spawn({
            let db = db.clone();
            async move { kek::initialize(&db, &keys).await }
        });
        let (_, _, waiting_query) = blocked_backend(&db, writer_pid).await;
        assert!(waiting_query.contains("FROM projects"), "{waiting_query}");
        sqlx::query("SELECT pg_advisory_unlock(701030)")
            .execute(&mut gate)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), initialize)
            .await
            .expect("initialization should finish after the resource update resumes")
            .unwrap()
            .unwrap();
    } else {
        let (initialized, report) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(kek::initialize(&db, &keys), kek::status(&db))
        })
        .await
        .expect("steady-state KEK reads should finish while the project is locked");
        assert_eq!(*initialized.unwrap(), *decoy);
        let report = report.unwrap();
        assert_eq!(report["version"], 1);
        assert_eq!(report["oauth_client_secret_envelopes"], 1);
        assert_eq!(report["api_resource_secret_envelopes"], 1);
        assert!(!update.is_finished());
        sqlx::query("SELECT pg_advisory_unlock(701030)")
            .execute(&mut gate)
            .await
            .unwrap();
    }
    let updated = tokio::time::timeout(Duration::from_secs(10), update)
        .await
        .unwrap()
        .unwrap();
    status(&updated, StatusCode::OK);
    let client_id: Uuid = client["id"].as_str().unwrap().parse().unwrap();
    let retained = sqlx::query_scalar::<_, String>(
        "SELECT scope FROM client_resource_scopes WHERE project_id=$1 AND client_id=$2",
    )
    .bind(project)
    .bind(client_id)
    .fetch_all(&db)
    .await
    .unwrap();
    assert_eq!(retained, ["data.read"]);
    drop_test_schema(control, db, schema).await;
}

async fn seed_signing_and_domain_envelopes(db: &PgPool, project: Uuid) {
    let kid = Uuid::new_v4();
    let (signing, jwk) = security::signing_key(&TEST_KEK, 1, project, kid)
        .await
        .unwrap();
    sqlx::query("INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk) VALUES ($1,$2,1,$3,$4)")
        .bind(project).bind(kid).bind(signing).bind(jwk).execute(db).await.unwrap();
    let domain = security::seal_domain_txt(&TEST_KEK, 1, project, LOGIN, "txt").unwrap();
    sqlx::query("UPDATE projects SET domain_txt_envelope=$2 WHERE id=$1")
        .bind(project)
        .bind(domain)
        .execute(db)
        .await
        .unwrap();
}

#[tokio::test]
async fn kek_initialize_and_rewrap_allow_a_hostless_draft() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, _) = oauth_test_project(&db).await;
    create_revealable_pair(&browser).await;
    seed_signing_and_domain_envelopes(&db, project).await;
    sqlx::query("INSERT INTO projects (id,name,probe) VALUES ($1,'Hostless draft','')")
        .bind(Uuid::new_v4())
        .execute(&db)
        .await
        .unwrap();

    let destination_key = [83; 32];
    let keys = kek::Keyring::test_versions([(1, TEST_KEK), (2, destination_key)]);
    let decoy = kek::initialize(&db, &keys).await.unwrap();
    let report = kek::rewrap(&db, &keys, 1, 2, 0).await.unwrap();
    assert_eq!(report["changed"], true);
    for field in [
        "domain_txt_envelopes",
        "signing_envelopes",
        "oauth_client_secret_envelopes",
        "api_resource_secret_envelopes",
    ] {
        assert_eq!(report[field], 1, "{field}");
    }
    let destination = kek::Keyring::test_versions([(2, destination_key)]);
    assert_eq!(*kek::initialize(&db, &destination).await.unwrap(), *decoy);
    drop_test_schema(control, db, schema).await;
}

#[tokio::test]
async fn kek_rewrap_authenticates_all_envelopes_and_rolls_back_on_final_failure() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, _) = oauth_test_project(&db).await;
    let (client, resource) = create_revealable_pair(&browser).await;
    let client_clear = reveal_written_secret(&browser, &client, "website").await;
    let resource_clear = reveal_written_secret(&browser, &resource, "mcp-resource").await;
    let resource_id: Uuid = resource["id"].as_str().unwrap().parse().unwrap();
    seed_signing_and_domain_envelopes(&db, project).await;

    let counts = |report: &Value| {
        for field in [
            "signing_envelopes",
            "domain_txt_envelopes",
            "oauth_client_secret_envelopes",
            "api_resource_secret_envelopes",
        ] {
            assert_eq!(report[field], 1, "{field}");
        }
    };
    counts(&kek::status(&db).await.unwrap());
    let snapshot = async || {
        sqlx::query_scalar::<_, Value>(
            "SELECT jsonb_build_array(
                (SELECT to_jsonb(p) FROM kek_policy p),
                (SELECT jsonb_agg(to_jsonb(v) ORDER BY version) FROM kek_versions v),
                (SELECT jsonb_build_array(kek_version,encrypted_key) FROM signing_keys),
                (SELECT jsonb_build_array(domain_txt_kek_version,domain_txt_envelope) FROM projects),
                (SELECT jsonb_build_array(secret_kek_version,secret_envelope) FROM oauth_clients),
                (SELECT jsonb_build_array(secret_kek_version,secret_envelope) FROM api_resources)
            )"
        ).fetch_one(&db).await.unwrap()
    };
    let read_resource =
        sqlx::query_scalar::<_, Vec<u8>>("SELECT secret_envelope FROM api_resources")
            .fetch_one(&db)
            .await
            .unwrap();
    let set_resource = async |envelope: &[u8]| {
        sqlx::query("UPDATE api_resources SET secret_envelope=$2 WHERE id=$1")
            .bind(resource_id)
            .bind(envelope)
            .execute(&db)
            .await
            .unwrap();
    };
    let wrong_purpose = security::seal_secret(
        &TEST_KEK,
        1,
        security::SecretContext {
            purpose: security::SecretPurpose::OAuthClient,
            project,
            id: resource_id,
            revision: resource["secret_revision"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap(),
        },
        client_clear.as_bytes(),
    )
    .unwrap();
    set_resource(&wrong_purpose).await;
    assert_eq!(
        post_json(
            &browser,
            REVEAL_SECRET,
            json!({
                "id":resource["id"],"kind":"mcp-resource","revision":resource["secret_revision"]
            }),
            StatusCode::CONFLICT
        )
        .await["error"],
        "kek_envelope_authentication_failed"
    );

    let destination_key = [83; 32];
    let keys = kek::Keyring::test_versions([(1, TEST_KEK), (2, destination_key)]);
    let before = snapshot().await;
    let Err(Error(status, code)) = kek::rewrap(&db, &keys, 1, 2, 0).await else {
        panic!("rewrap accepted a damaged resource envelope");
    };
    assert_eq!(
        (status, code),
        (StatusCode::CONFLICT, "kek_envelope_authentication_failed")
    );
    assert_eq!(snapshot().await, before);

    set_resource(&read_resource).await;
    let report = kek::rewrap(&db, &keys, 1, 2, 0).await.unwrap();
    assert_eq!(report["changed"], true);
    counts(&report);
    let after = snapshot().await;
    let destination = kek::Keyring::test_versions([(2, destination_key)]);
    let report = kek::rewrap(&db, &destination, 1, 2, 0).await.unwrap();
    assert_eq!(report["changed"], false);
    counts(&report);
    assert_eq!(snapshot().await, after);
    let status = kek::status(&db).await.unwrap();
    counts(&status);
    assert_eq!(status["version"], 2);
    assert_eq!(status["revision"], 1);

    let proof = browser.session.split_once('=').unwrap().1.to_owned();
    let destination_app = oauth_test_app_with_keys(&db, destination).await;
    let browser = oauth_test_browser(
        destination_app,
        proof,
        browser.delivery_session.unwrap(),
        None,
    );
    assert_eq!(
        reveal_written_secret(&browser, &client, "website").await,
        client_clear
    );
    assert_eq!(
        reveal_written_secret(&browser, &resource, "mcp-resource").await,
        resource_clear
    );
    drop_test_schema(control, db, schema).await;
}

mod personal_access_tokens {
    use super::*;
    use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

    const ISSUE: &str = "/api/project/personal-tokens";
    const MEMBER_REVOKE: &str = "/api/project/personal-tokens/revoke";
    const ADMIN_REVOKE: &str = "/api/project/admin/personal-tokens/revoke";
    const RESOURCES: &str = "/api/project/admin/resources";

    async fn resource(
        browser: &Browser,
        member: Uuid,
        name: &str,
        format: &str,
        email: bool,
    ) -> Value {
        let mut resource = post_json(browser, RESOURCES, json!({
            "name":name,"uri":format!("https://tool.example.org/{name}"),"access_token_format":format,
            "jwt_include_email":email,"allow_personal_tokens":true,
            "scopes":[{"scope":"write","description":"Write"},{"scope":"Read","description":"Read"}]
        }), StatusCode::OK).await;
        status(&browser.json(Method::POST,"/api/project/admin/mcp/access",json!({
            "resource":resource["id"],"scope":"Read","kind":"member","subject":member,"allow":true
        }),"").await, StatusCode::NO_CONTENT);
        resource["jwt_include_email"] = json!(email);
        resource
    }

    fn request(member: Uuid, resource: &Value) -> Value {
        json!({"account_id":member,"resource_id":resource["id"],"name":"  Work  ",
            "scopes":["Read"],"expires_in_days":7,"jwt_include_email":resource["jwt_include_email"]})
    }

    async fn issue(browser: &Browser, member: Uuid, resource: &Value) -> Value {
        let response = browser
            .json(Method::POST, ISSUE, request(member, resource), "")
            .await;
        assert_eq!(
            response
                .headers()
                .get(header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        json(response, StatusCode::OK).await
    }

    fn id(value: &Value) -> Uuid {
        value["id"].as_str().unwrap().parse().unwrap()
    }

    #[tokio::test]
    async fn sweeper_deletes_expired_and_revoked_pats_and_skips_locked_rows() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (browser, _, member) = oauth_test_project(&db).await;
        let opaque = resource(&browser, member, "opaque-cleanup", "opaque", false).await;
        let jwt = resource(&browser, member, "jwt-cleanup", "jwt", false).await;
        let expired_opaque = id(&issue(&browser, member, &opaque).await);
        let expired_jwt = id(&issue(&browser, member, &jwt).await);
        let revoked_opaque = id(&issue(&browser, member, &opaque).await);
        let revoked_jwt = id(&issue(&browser, member, &jwt).await);
        let locked = id(&issue(&browser, member, &opaque).await);
        let live = id(&issue(&browser, member, &jwt).await);
        sqlx::query(
            "UPDATE mcp_personal_tokens
            SET created_at=created_at-interval '8 days', expires_at=expires_at-interval '8 days'
            WHERE id=ANY($1)",
        )
        .bind(&[expired_opaque, expired_jwt, locked][..])
        .execute(&db)
        .await
        .unwrap();
        sqlx::query(
            "UPDATE mcp_personal_tokens SET revoked_at=clock_timestamp(), public_jwk=NULL
            WHERE id=ANY($1)",
        )
        .bind(&[revoked_opaque, revoked_jwt][..])
        .execute(&db)
        .await
        .unwrap();
        let mut locker = db.begin().await.unwrap();
        sqlx::query("SELECT id FROM mcp_personal_tokens WHERE id=$1 FOR UPDATE")
            .bind(locked)
            .execute(&mut *locker)
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), prune_expired(&db))
            .await
            .expect("the sweeper should skip locked PATs");
        let remaining = async || -> Vec<Uuid> {
            sqlx::query_scalar("SELECT id FROM mcp_personal_tokens ORDER BY id")
                .fetch_all(&db)
                .await
                .unwrap()
        };
        let mut expected = [locked, live];
        expected.sort();
        assert_eq!(remaining().await, expected);
        locker.commit().await.unwrap();
        prune_expired(&db).await;
        assert_eq!(remaining().await, [live]);
        drop_test_schema(control, db, schema).await;
    }

    async fn configure(browser: &Browser, resource: &Value, mut change: Value) -> Value {
        let path = format!("{RESOURCES}/{}", id(resource));
        let before = json(browser.get(&path, "").await, StatusCode::OK).await;
        change["revision"] = before["revision"].clone();
        json(
            browser.json(Method::PATCH, &path, change, "").await,
            StatusCode::OK,
        )
        .await
    }

    #[tokio::test]
    async fn issuance_rejects_an_outdated_email_disclosure() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (browser, project, member) = oauth_test_project(&db).await;
        let jwt = resource(&browser, member, "jwt", "jwt", false).await;
        let opaque = resource(&browser, member, "opaque", "opaque", false).await;
        let stale = request(member, &jwt);
        configure(&browser, &jwt, json!({"jwt_include_email":true})).await;
        let mut opaque_with_email = request(member, &opaque);
        opaque_with_email["jwt_include_email"] = json!(true);

        for payload in [stale, opaque_with_email] {
            assert_eq!(
                post_json(&browser, ISSUE, payload, StatusCode::CONFLICT).await["error"],
                "personal_token_disclosure_changed"
            );
        }
        let count: i64 =
            sqlx::query_scalar("SELECT count(*) FROM mcp_personal_tokens WHERE project_id=$1")
                .bind(project)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(count, 0);
        let jwks = json(browser.get("/oauth/jwks", "").await, StatusCode::OK).await;
        assert!(
            jwks["keys"]
                .as_array()
                .unwrap()
                .iter()
                .all(|key| !key["kid"].as_str().unwrap().starts_with("53535054-"))
        );
        drop_test_schema(control, db, schema).await;
    }

    #[tokio::test]
    async fn opaque_lifecycle_and_projections() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (browser, project, member) = oauth_test_project(&db).await;
        let first = resource(&browser, member, "first", "opaque", false).await;
        let second = resource(&browser, member, "second", "opaque", false).await;
        let secret = reveal_written_secret(&browser, &first, "mcp-resource").await;
        let wrong_secret = reveal_written_secret(&browser, &second, "mcp-resource").await;
        let previous = security::token();
        sqlx::query("UPDATE api_resources SET previous_secret_digest=$3,
            previous_secret_expires_at=clock_timestamp()+interval '1 hour' WHERE project_id=$1 AND id=$2")
            .bind(project).bind(id(&first)).bind(security::digest(&previous)).execute(&db).await.unwrap();

        for name in ["Overlap A", "Overlap B"] {
            let group: Uuid = sqlx::query_scalar(
                "INSERT INTO project_groups (project_id,id,name)
                VALUES ($1,gen_random_uuid(),$2) RETURNING id",
            )
            .bind(project)
            .bind(name)
            .fetch_one(&db)
            .await
            .unwrap();
            sqlx::query(
                "INSERT INTO group_members (project_id,group_id,user_id) VALUES ($1,$2,$3)",
            )
            .bind(project)
            .bind(group)
            .bind(member)
            .execute(&db)
            .await
            .unwrap();
            sqlx::query("INSERT INTO mcp_group_scopes VALUES ($1,$2,'Read',$3)")
                .bind(project)
                .bind(id(&first))
                .bind(group)
                .execute(&db)
                .await
                .unwrap();
        }
        sqlx::query("INSERT INTO mcp_scopes VALUES ($1,$2,'openid','Reserved')")
            .bind(project)
            .bind(id(&first))
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO mcp_user_scopes VALUES ($1,$2,'openid',$3)")
            .bind(project)
            .bind(id(&first))
            .bind(member)
            .execute(&db)
            .await
            .unwrap();

        let account = || async {
            json(
                browser.get("/api/project/account", "").await,
                StatusCode::OK,
            )
            .await
        };
        assert_eq!(
            account().await["personal_token_resources"][0]["scopes"],
            json!([{"name":"Read","description":"Read"}])
        );
        let mut bad = request(member, &first);
        bad["scopes"] = json!(["openid"]);
        assert_eq!(
            post_json(&browser, ISSUE, bad, StatusCode::BAD_REQUEST).await["error"],
            "invalid_personal_token"
        );
        assert_eq!(
            post_json(
                &browser,
                ISSUE,
                request(Uuid::new_v4(), &first),
                StatusCode::CONFLICT
            )
            .await["error"],
            "mcp_account_changed"
        );
        let unbound = Browser {
            delivery_session: None,
            ..browser.clone()
        };
        assert_eq!(
            post_json(
                &unbound,
                ISSUE,
                request(member, &first),
                StatusCode::CONFLICT
            )
            .await["error"],
            "security_session_changed"
        );

        let issued = issue(&browser, member, &first).await;
        assert_eq!(issued["name"], "Work");
        let clear = issued["token"].as_str().unwrap();
        let introspect = async |resource, secret: &str| {
            json(
                browser
                    .basic_form("/oauth/introspect", resource, secret, &[("token", clear)])
                    .await,
                StatusCode::OK,
            )
            .await
        };
        assert_eq!(
            introspect(id(&second), &wrong_secret).await,
            json!({"active":false})
        );
        let active = introspect(id(&first), &secret).await;
        assert_eq!(active["client_id"], issued["id"]);
        assert_eq!(active["sub"], json!(member));
        assert_eq!(active["scope"], "Read");
        let last_used = || async {
            sqlx::query_scalar::<_, String>(
                "SELECT last_used_at::text FROM mcp_personal_tokens WHERE id=$1",
            )
            .bind(id(&issued))
            .fetch_one(&db)
            .await
            .unwrap()
        };
        let original = last_used().await;
        assert_eq!(introspect(id(&first), &previous).await, active);
        assert_eq!(last_used().await, original);
        sqlx::query("UPDATE mcp_personal_tokens SET created_at=created_at-interval '2 minutes',
            expires_at=expires_at-interval '2 minutes',last_used_at=last_used_at-interval '61 seconds' WHERE id=$1")
            .bind(id(&issued)).execute(&db).await.unwrap();
        let earlier = last_used().await;
        assert_eq!(introspect(id(&first), &secret).await["active"], true);
        assert_ne!(last_used().await, earlier);

        let projected = account().await;
        assert_eq!(projected["personal_tokens"][0]["id"], issued["id"]);
        assert!(projected["personal_tokens"][0].get("token").is_none());
        let configured = json(
            browser
                .get(&format!("{RESOURCES}/{}", id(&first)), "")
                .await,
            StatusCode::OK,
        )
        .await;
        assert_eq!(configured["allow_personal_tokens"], true);
        assert_eq!(configured["personal_tokens"][0]["email"], MEMBER);
        assert!(
            configured["personal_tokens"][0]
                .get("token_digest")
                .is_none()
        );
        for _ in 0..2 {
            status(
                &browser
                    .basic_form("/oauth/revoke", id(&first), &previous, &[("token", clear)])
                    .await,
                StatusCode::OK,
            );
        }
        assert_eq!(
            introspect(id(&first), &secret).await,
            json!({"active":false})
        );
        for endpoint in [MEMBER_REVOKE, ADMIN_REVOKE] {
            let issued = issue(&browser, member, &first).await;
            let mut payload = json!({"id":issued["id"]});
            if endpoint == MEMBER_REVOKE {
                payload["account_id"] = json!(member);
            }
            for _ in 0..2 {
                status(
                    &browser
                        .json(Method::POST, endpoint, payload.clone(), "")
                        .await,
                    StatusCode::NO_CONTENT,
                );
            }
        }
        let events: i64 = sqlx::query_scalar("SELECT count(*) FROM audit_events WHERE project_id=$1 AND action='personal_token.revoked'")
            .bind(project).fetch_one(&db).await.unwrap();
        assert_eq!(events, 3);
        assert_eq!(account().await["personal_tokens"], json!([]));
        drop_test_schema(control, db, schema).await;
    }

    fn verify(token: &str, jwk: &Value, audience: &str) -> jsonwebtoken::errors::Result<Value> {
        let key = DecodingKey::from_rsa_components(
            jwk["n"].as_str().unwrap(),
            jwk["e"].as_str().unwrap(),
        )?;
        let mut validation = Validation::new(Algorithm::RS256);
        validation.set_audience(&[audience]);
        validation.set_issuer(&[format!("https://{LOGIN}")]);
        Ok(decode::<Value>(token, &key, &validation)?.claims)
    }

    #[tokio::test]
    async fn jwt_lifecycle_with_warm_issuer_cache_and_selective_withdrawal() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (project, member, proof, session) = seed_oauth_test_project(&db).await;
        let app = oauth_test_app(&db).await;
        let browser = oauth_test_browser(app.clone(), proof, session, None);
        let kid = Uuid::new_v4();
        let (encrypted, jwk) = security::signing_key(&TEST_KEK, 1, project, kid)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk)
            VALUES ($1,$2,1,$3,$4)",
        )
        .bind(project)
        .bind(kid)
        .bind(encrypted)
        .bind(jwk.clone())
        .execute(&db)
        .await
        .unwrap();

        let mut tx = db.begin().await.unwrap();
        let exp: i64 =
            sqlx::query_scalar("SELECT floor(extract(epoch FROM clock_timestamp()))::bigint+300")
                .fetch_one(&mut *tx)
                .await
                .unwrap();
        let signer = signing_keys::ActiveSigner::load(&mut tx, project)
            .await
            .unwrap();
        let normal = signer
            .issue(
                &mut tx,
                &app,
                project,
                "at+jwt",
                json!({"iss":format!("https://{LOGIN}"),"aud":MCP_URI,"sub":member,"exp":exp}),
                exp,
            )
            .await
            .unwrap();
        tx.commit().await.unwrap();

        let first = resource(&browser, member, "first", "jwt", true).await;
        let second = resource(&browser, member, "second", "jwt", false).await;
        let a = issue(&browser, member, &first).await;
        let b = issue(&browser, member, &second).await;
        let jwks = || async {
            json(browser.get("/oauth/jwks", "").await, StatusCode::OK).await["keys"]
                .as_array()
                .unwrap()
                .clone()
        };
        let keys = jwks().await;
        assert_eq!(keys.len(), 3);
        assert_eq!(keys[0], jwk);
        for (issued, other, email) in [(&a, &b, true), (&b, &a, false)] {
            let clear = issued["token"].as_str().unwrap();
            let header = decode_header(clear).unwrap();
            assert_eq!(header.typ.as_deref(), Some("at+jwt"));
            assert_eq!(header.kid.as_deref(), issued["id"].as_str());
            let jwk = keys.iter().find(|key| key["kid"] == issued["id"]).unwrap();
            let other_jwk = keys.iter().find(|key| key["kid"] == other["id"]).unwrap();
            let aud = issued["resource_uri"].as_str().unwrap();
            let claims = verify(clear, jwk, aud).unwrap();
            assert!(verify(clear, other_jwk, aud).is_err());
            assert_eq!(claims["client_id"], issued["id"]);
            assert_eq!(claims["sub"], json!(member));
            assert_ne!(claims["jti"], issued["id"]);
            assert_eq!(claims["scope"], "Read");
            let stored: (i64, i64) = sqlx::query_as(
                "SELECT extract(epoch FROM created_at)::bigint,
                extract(epoch FROM expires_at)::bigint FROM mcp_personal_tokens WHERE id=$1",
            )
            .bind(id(issued))
            .fetch_one(&db)
            .await
            .unwrap();
            assert_eq!(claims["iat"], stored.0);
            assert_eq!(claims["exp"], stored.1);
            if email {
                assert_eq!(claims["email"], MEMBER);
                assert_eq!(claims["email_verified"], false);
            } else {
                assert!(claims.get("email").is_none() && claims.get("email_verified").is_none());
            }
        }
        assert!(verify(&normal, &keys[0], MCP_URI).is_ok());
        status(
            &browser
                .json(
                    Method::POST,
                    MEMBER_REVOKE,
                    json!({"id":a["id"],"account_id":member}),
                    "",
                )
                .await,
            StatusCode::NO_CONTENT,
        );
        let keys = jwks().await;
        assert_eq!(keys.len(), 2);
        assert_eq!(keys[1]["kid"], b["id"]);
        assert!(verify(&normal, &keys[0], MCP_URI).is_ok());
        assert!(
            verify(
                b["token"].as_str().unwrap(),
                &keys[1],
                b["resource_uri"].as_str().unwrap()
            )
            .is_ok()
        );
        let signer_count: i64 = sqlx::query_scalar("SELECT count(*) FROM signing_keys")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(signer_count, 1);
        drop_test_schema(control, db, schema).await;
    }

    async fn member_browser(db: &PgPool, app: &App, project: Uuid) -> (Browser, Uuid) {
        let user = Uuid::new_v4();
        let proof = security::token();
        sqlx::query(
            "INSERT INTO project_users (project_id,id,email,password_hash,role)
            VALUES ($1,$2,$3,'unused','member')",
        )
        .bind(project)
        .bind(user)
        .bind(format!("{user}@example.org"))
        .execute(db)
        .await
        .unwrap();
        let session = sqlx::query_scalar(
            "INSERT INTO project_sessions (project_id,user_id,digest)
            VALUES ($1,$2,$3) RETURNING id",
        )
        .bind(project)
        .bind(user)
        .bind(security::digest(&proof))
        .fetch_one(db)
        .await
        .unwrap();
        (oauth_test_browser(app.clone(), proof, session, None), user)
    }

    #[tokio::test]
    async fn member_disable_serializes_with_signed_jwt_in_both_orders() {
        use tokio::{sync::oneshot, time::timeout};
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (project, _, proof, session) = seed_oauth_test_project(&db).await;
        let app = oauth_test_app(&db).await;
        let admin = oauth_test_browser(app.clone(), proof, session, None);
        let (member, user) = member_browser(&db, &app, project).await;
        let (other, other_user) = member_browser(&db, &app, project).await;
        let binding = resource(&admin, user, "work", "jwt", false).await;
        status(&admin.json(Method::POST,"/api/project/admin/mcp/access",json!({
            "resource":binding["id"],"scope":"Read","kind":"member","subject":other_user,"allow":true
        }),"").await, StatusCode::NO_CONTENT);
        let disable = async |user| {
            timeout(
                Duration::from_secs(5),
                admin.json(
                    Method::POST,
                    "/api/project/admin/member/status",
                    json!({"id":user,"disabled":true}),
                    "",
                ),
            )
            .await
            .expect("issuance held the project lock")
        };
        let (signed, ready) = oneshot::channel();
        let (resume, wait) = oneshot::channel();
        *app.0.pat_signed.lock().unwrap() = Some((signed, wait));
        let payload = request(user, &binding);
        let in_flight =
            tokio::spawn(async move { member.json(Method::POST, ISSUE, payload, "").await });
        timeout(Duration::from_secs(30), ready)
            .await
            .unwrap()
            .unwrap();
        status(&disable(user).await, StatusCode::NO_CONTENT);
        resume.send(()).unwrap();
        assert_eq!(
            json(in_flight.await.unwrap(), StatusCode::UNAUTHORIZED).await["error"],
            "authentication_required"
        );
        let total: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_personal_tokens")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(total, 0);
        assert_eq!(
            json(admin.get("/oauth/jwks", "").await, StatusCode::OK).await["keys"],
            json!([])
        );

        let issued = issue(&other, other_user, &binding).await;
        status(&disable(other_user).await, StatusCode::NO_CONTENT);
        let revoked: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL AND public_jwk IS NULL
            FROM mcp_personal_tokens WHERE id=$1",
        )
        .bind(id(&issued))
        .fetch_one(&db)
        .await
        .unwrap();
        assert!(revoked);
        assert_eq!(
            json(admin.get("/oauth/jwks", "").await, StatusCode::OK).await["keys"],
            json!([])
        );
        drop_test_schema(control, db, schema).await;
    }

    async fn check_violation(query: &str, db: &PgPool, id: Uuid) {
        let error = sqlx::query(query).bind(id).execute(db).await.unwrap_err();
        assert_eq!(
            error.as_database_error().unwrap().code().as_deref(),
            Some("23514"),
            "{query}: {error}"
        );
    }

    #[tokio::test]
    async fn migration_guards_pat_namespace_and_row_invariants() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        migrate_through(&db, 30).await;
        let (project, user, _, _) = seed_oauth_test_project(&db).await;
        let resource = Uuid::new_v4();
        sqlx::query("INSERT INTO api_resources (project_id,id,uri,name,revision,secret_digest,secret_revision)
            VALUES ($1,$2,$3,'Existing',gen_random_uuid(),decode(repeat('12',32),'hex'),gen_random_uuid())")
            .bind(project).bind(resource).bind(MCP_URI).execute(&db).await.unwrap();
        MIGRATOR.run(&db).await.unwrap();
        let opted_in: bool =
            sqlx::query_scalar("SELECT allow_personal_tokens FROM api_resources WHERE id=$1")
                .bind(resource)
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(!opted_in);
        let pat: Uuid = "53535054-0000-8000-8000-000000000001".parse().unwrap();
        let v4: Uuid = "53535054-0000-4000-8000-000000000001".parse().unwrap();
        let reserved: (bool, bool) =
            sqlx::query_as("SELECT mcp_is_pat_uuid($1),mcp_is_pat_uuid($2)")
                .bind(pat)
                .bind(v4)
                .fetch_one(&db)
                .await
                .unwrap();
        assert_eq!(reserved, (true, false));
        let insert_client = "INSERT INTO oauth_clients
            (project_id,id,name,client_type,token_auth_method,revision,oidc_enabled)
            SELECT id,$1,'Client','native_public','none',gen_random_uuid(),true FROM projects";
        sqlx::query(insert_client)
            .bind(v4)
            .execute(&db)
            .await
            .unwrap();
        check_violation(insert_client, &db, pat).await;
        check_violation(
            "INSERT INTO signing_keys (project_id,kid,kek_version,encrypted_key,jwk)
            SELECT id,$1,1,decode('12','hex'),'{}' FROM projects",
            &db,
            pat,
        )
        .await;

        sqlx::query("INSERT INTO mcp_personal_tokens
            (id,project_id,user_id,resource_id,name,scopes,email_included,token_digest,created_at,expires_at)
            VALUES ($1,$2,$3,$4,'Valid','[\"A\",\"a\"]',false,decode(repeat('00',32),'hex'),
                date_trunc('second',now()),date_trunc('second',now())+interval '168 hours')")
            .bind(pat).bind(project).bind(user).bind(resource).execute(&db).await.unwrap();
        for change in [
            "id=gen_random_uuid()",
            "name=' lead'",
            "name=repeat('a',101)",
            "name=E'bad\\tname'",
            "scopes='[\"a\",\"A\"]'",
            "scopes='[\"a\",\"a\"]'",
            "scopes='[\"a b\"]'",
            "scopes='[\"email\"]'",
            "scopes='[]'",
            "scopes='[12]'",
            "scopes='{}'",
            "expires_at=created_at+interval '1 hour'",
            "token_digest=decode('00','hex')",
            "token_digest=NULL",
            "email_included=true",
            "last_used_at=expires_at",
            "last_used_at=created_at-interval '1 second'",
            "revoked_at=created_at-interval '1 second'",
            "public_jwk='{}'",
            "kid=id,token_digest=NULL,public_jwk='{}'",
        ] {
            check_violation(
                &format!("UPDATE mcp_personal_tokens SET {change} WHERE id=$1"),
                &db,
                pat,
            )
            .await;
        }
        sqlx::query("UPDATE mcp_personal_tokens SET kid=id,token_digest=NULL,
            public_jwk=jsonb_build_object('kty','RSA','use','sig','alg','RS256','kid',id,'n','g' || repeat('A',340) || 'Q','e','AQAB')
            WHERE id=$1").bind(pat).execute(&db).await.unwrap();
        for change in [
            "public_jwk=public_jwk||'{\"extra\":true}'",
            "public_jwk=public_jwk-'e'",
            "public_jwk=jsonb_set(public_jwk,'{e}','\"AQ\"')",
            "public_jwk=jsonb_set(public_jwk,'{n}','42')",
            "public_jwk=jsonb_set(public_jwk,'{n}','\"short\"')",
            "public_jwk=jsonb_set(public_jwk,'{n}',to_jsonb('A' || repeat('A',340) || 'Q'))",
            "public_jwk=jsonb_set(public_jwk,'{n}',to_jsonb('g' || repeat('A',340) || 'A'))",
            "public_jwk=jsonb_set(public_jwk,'{n}',to_jsonb('g' || repeat('A',340) || 'g'))",
            "public_jwk=jsonb_set(public_jwk,'{n}',to_jsonb('g' || repeat('A',340) || 'R'))",
            "public_jwk=jsonb_set(public_jwk,'{n}',to_jsonb(repeat('a',342)))",
            "public_jwk=jsonb_set(public_jwk,'{kid}','\"other\"')",
            "revoked_at=clock_timestamp()",
            "public_jwk=NULL",
            "last_used_at=created_at",
        ] {
            check_violation(
                &format!("UPDATE mcp_personal_tokens SET {change} WHERE id=$1"),
                &db,
                pat,
            )
            .await;
        }
        sqlx::query("DELETE FROM project_sessions WHERE project_id=$1 AND user_id=$2")
            .bind(project)
            .bind(user)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("DELETE FROM project_users WHERE project_id=$1 AND id=$2")
            .bind(project)
            .bind(user)
            .execute(&db)
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar("SELECT count(*) FROM mcp_personal_tokens")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(count, 0);
        drop_test_schema(control, db, schema).await;
    }

    #[tokio::test]
    async fn issuance_caps_and_key_generation_backpressure() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (project, user, proof, session) = seed_oauth_test_project(&db).await;
        let app = oauth_test_app(&db).await;
        let browser = oauth_test_browser(app.clone(), proof, session, None);
        let opaque = resource(&browser, user, "opaque", "opaque", false).await;
        for _ in 0..5 {
            issue(&browser, user, &opaque).await;
        }
        assert_eq!(
            post_json(
                &browser,
                ISSUE,
                request(user, &opaque),
                StatusCode::CONFLICT
            )
            .await["error"],
            "personal_token_limit_reached"
        );
        let jwt = resource(&browser, user, "jwt", "jwt", false).await;
        let permit = app
            .0
            .pat_key_slots
            .clone()
            .try_acquire_many_owned(2)
            .unwrap();
        for _ in 0..5 {
            assert_eq!(
                post_json(
                    &browser,
                    ISSUE,
                    request(user, &jwt),
                    StatusCode::TOO_MANY_REQUESTS
                )
                .await["error"],
                "try_again_later"
            );
        }
        drop(permit);
        assert_eq!(
            post_json(
                &browser,
                ISSUE,
                request(user, &jwt),
                StatusCode::TOO_MANY_REQUESTS
            )
            .await["error"],
            "try_again_later"
        );
        *app.0.rates.lock().unwrap() = RateState::default();
        for _ in 0..30 {
            app.limit(None, "pat.jwt.ip", "127.0.0.1").unwrap();
        }
        assert_eq!(
            post_json(
                &browser,
                ISSUE,
                request(user, &jwt),
                StatusCode::TOO_MANY_REQUESTS
            )
            .await["error"],
            "try_again_later"
        );
        *app.0.rates.lock().unwrap() = RateState::default();

        let (_, other) = member_browser(&db, &app, project).await;
        sqlx::query("WITH seeds AS (
            SELECT ('53535054-0000-8000-8000-' || lpad(n::text,12,'0'))::uuid AS id
            FROM generate_series(1,32) n
         )
         INSERT INTO mcp_personal_tokens
             (id,project_id,user_id,resource_id,name,scopes,email_included,kid,public_jwk,created_at,expires_at)
         SELECT id,$1,$2,$3,'Seed','[\"Read\"]',false,id,
             jsonb_build_object('kty','RSA','use','sig','alg','RS256','kid',id,'n','g' || repeat('A',340) || 'Q','e','AQAB'),
             date_trunc('second',now()),date_trunc('second',now())+interval '168 hours' FROM seeds")
            .bind(project).bind(other).bind(id(&jwt)).execute(&db).await.unwrap();
        assert_eq!(
            post_json(&browser, ISSUE, request(user, &jwt), StatusCode::CONFLICT).await["error"],
            "project_personal_token_limit_reached"
        );
        drop_test_schema(control, db, schema).await;
    }

    async fn assert_withdrawn(db: &PgPool, issued: &Value) {
        let withdrawn: bool = sqlx::query_scalar(
            "SELECT revoked_at IS NOT NULL AND public_jwk IS NULL
            FROM mcp_personal_tokens WHERE id=$1",
        )
        .bind(id(issued))
        .fetch_one(db)
        .await
        .unwrap();
        assert!(withdrawn);
    }

    #[tokio::test]
    async fn policy_changes_withdraw_existing_tokens() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (browser, project, user) = oauth_test_project(&db).await;
        let opaque = resource(&browser, user, "opaque", "opaque", false).await;
        let jwt = resource(&browser, user, "jwt", "jwt", false).await;
        for (resource, withdraw, restore) in [
            (
                &opaque,
                json!({"allow_personal_tokens":false}),
                json!({"allow_personal_tokens":true}),
            ),
            (&opaque, json!({"enabled":false}), json!({"enabled":true})),
            (
                &jwt,
                json!({"jwt_include_email":true}),
                json!({"jwt_include_email":false}),
            ),
        ] {
            let first = issue(&browser, user, resource).await;
            configure(&browser, resource, withdraw).await;
            assert_withdrawn(&db, &first).await;
            if resource == &jwt {
                let mut reviewed = resource.clone();
                reviewed["jwt_include_email"] = json!(true);
                let with_email = issue(&browser, user, &reviewed).await;
                configure(&browser, resource, restore).await;
                assert_withdrawn(&db, &with_email).await;
            } else {
                assert_eq!(
                    post_json(
                        &browser,
                        ISSUE,
                        request(user, resource),
                        StatusCode::CONFLICT
                    )
                    .await["error"],
                    "personal_tokens_disabled"
                );
                configure(&browser, resource, restore).await;
            }
        }

        let group: Uuid = sqlx::query_scalar(
            "INSERT INTO project_groups (project_id,id,name)
            VALUES ($1,gen_random_uuid(),'Overlap') RETURNING id",
        )
        .bind(project)
        .fetch_one(&db)
        .await
        .unwrap();
        sqlx::query("INSERT INTO group_members (project_id,group_id,user_id) VALUES ($1,$2,$3)")
            .bind(project)
            .bind(group)
            .bind(user)
            .execute(&db)
            .await
            .unwrap();
        sqlx::query("INSERT INTO mcp_group_scopes VALUES ($1,$2,'Read',$3)")
            .bind(project)
            .bind(id(&opaque))
            .bind(group)
            .execute(&db)
            .await
            .unwrap();
        let group_token = issue(&browser, user, &opaque).await;
        status(&browser.json(Method::POST,"/api/project/admin/mcp/access",json!({
            "resource":opaque["id"],"scope":"Read","kind":"member","subject":user,"allow":false
        }),"").await,StatusCode::NO_CONTENT);
        let live: bool =
            sqlx::query_scalar("SELECT revoked_at IS NULL FROM mcp_personal_tokens WHERE id=$1")
                .bind(id(&group_token))
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(live);
        let membership = format!("/api/project/admin/groups/{group}/membership");
        let set_membership = async |allow| {
            status(
                &browser
                    .json(
                        Method::POST,
                        &membership,
                        json!({"user_id":user,"allow":allow}),
                        "",
                    )
                    .await,
                StatusCode::NO_CONTENT,
            );
        };
        set_membership(false).await;
        assert_withdrawn(&db, &group_token).await;
        set_membership(true).await;
        let deleted_group = issue(&browser, user, &opaque).await;
        status(
            &browser
                .json(
                    Method::POST,
                    &format!("/api/project/admin/groups/{group}/delete"),
                    json!({}),
                    "",
                )
                .await,
            StatusCode::NO_CONTENT,
        );
        assert_withdrawn(&db, &deleted_group).await;

        let scope_token = issue(&browser, user, &jwt).await;
        configure(
            &browser,
            &jwt,
            json!({"scopes":[{"scope":"write","description":"Write"}]}),
        )
        .await;
        assert_withdrawn(&db, &scope_token).await;
        let disposable = resource(&browser, user, "disposable", "opaque", false).await;
        let deleted_resource = issue(&browser, user, &disposable).await;
        status(
            &browser
                .json(
                    Method::DELETE,
                    &format!("{RESOURCES}/{}", id(&disposable)),
                    json!({"revision":disposable["revision"]}),
                    "",
                )
                .await,
            StatusCode::NO_CONTENT,
        );
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT FROM mcp_personal_tokens WHERE id=$1)")
                .bind(id(&deleted_resource))
                .fetch_one(&db)
                .await
                .unwrap();
        assert!(!exists);
        drop_test_schema(control, db, schema).await;
    }

    #[tokio::test]
    async fn password_and_recovery_withdraw_member_tokens() {
        let Some((control, db, schema)) = test_database().await else {
            return;
        };
        MIGRATOR.run(&db).await.unwrap();
        let (project, _, proof, session) = seed_oauth_test_project(&db).await;
        let app = oauth_test_app(&db).await;
        let admin = oauth_test_browser(app.clone(), proof, session, None);
        for action in ["password", "recovery", "compromise"] {
            let (browser, user) = member_browser(&db, &app, project).await;
            let resource = resource(&admin, user, action, "opaque", false).await;
            let token = issue(&browser, user, &resource).await;
            if action == "password" {
                let hash = new_password(&app, "Original-password-2026!".into())
                    .await
                    .unwrap();
                sqlx::query("UPDATE project_users SET password_hash=$2 WHERE id=$1")
                    .bind(user)
                    .bind(hash)
                    .execute(&db)
                    .await
                    .unwrap();
                status(
                    &browser
                        .json(
                            Method::POST,
                            "/api/project/password",
                            json!({
                                "account_id":user,"current_session_id":browser.delivery_session,
                                "password":"New-password-2026!"
                            }),
                            "",
                        )
                        .await,
                    StatusCode::NO_CONTENT,
                );
            } else {
                let recovery = post_json(
                    &admin,
                    "/api/project/admin/recover",
                    json!({"user":user,"revoke_passkeys":action=="compromise"}),
                    StatusCode::OK,
                )
                .await;
                if action == "recovery" {
                    let live: bool = sqlx::query_scalar(
                        "SELECT revoked_at IS NULL FROM mcp_personal_tokens WHERE id=$1",
                    )
                    .bind(id(&token))
                    .fetch_one(&db)
                    .await
                    .unwrap();
                    assert!(live);
                    status(&browser.json(Method::POST,"/api/project/recover/finish",json!({
                        "token":link_proof(&recovery),"password":"Recovered-password-2026!"
                    }),"").await, StatusCode::NO_CONTENT);
                }
            }
            assert_withdrawn(&db, &token).await;
        }
        drop_test_schema(control, db, schema).await;
    }

    #[tokio::test]
    async fn project_and_runtime_withdrawal_clear_pat_keys() {
        for action in ["pause", "retire", "runtime"] {
            let Some((control, db, schema)) = test_database().await else {
                return;
            };
            MIGRATOR.run(&db).await.unwrap();
            let (project, user, proof, session) = seed_oauth_test_project(&db).await;
            let app = oauth_test_app(&db).await;
            let browser = oauth_test_browser(app.clone(), proof, session, None);
            let resource = resource(&browser, user, "jwt", "jwt", false).await;
            let token = issue(&browser, user, &resource).await;
            if action == "runtime" {
                sqlx::query("DELETE FROM project_sessions")
                    .execute(&db)
                    .await
                    .unwrap();
                assert_eq!(
                    runtime_recovery::revoke(&db).await.unwrap()["changed"],
                    true
                );
                assert_eq!(
                    runtime_recovery::revoke(&db).await.unwrap()["changed"],
                    false
                );
            } else {
                let actor = Uuid::new_v4();
                let proof = security::token();
                sqlx::query(
                    "INSERT INTO console_users (id,email,password_hash)
                    VALUES ($1,'admin@example.org','unused')",
                )
                .bind(actor)
                .execute(&db)
                .await
                .unwrap();
                sqlx::query("INSERT INTO console_sessions (user_id,digest) VALUES ($1,$2)")
                    .bind(actor)
                    .bind(security::digest(&proof))
                    .execute(&db)
                    .await
                    .unwrap();
                let console = Browser {
                    router: console::router()
                        .route_layer(middleware::from_fn_with_state(
                            app.clone(),
                            console::boundary,
                        ))
                        .with_state(app),
                    host: ADMIN,
                    session: format!("{}={proof}", console::COOKIE),
                    csrf: security::token(),
                    delivery_session: None,
                };
                let (path, payload) = if action == "pause" {
                    ("domain/pause", json!({}))
                } else {
                    ("retire", json!({"expected_state":"active"}))
                };
                status(
                    &console
                        .json(
                            Method::POST,
                            &format!("/api/console/projects/{project}/{path}"),
                            payload,
                            "",
                        )
                        .await,
                    StatusCode::NO_CONTENT,
                );
            }
            assert_withdrawn(&db, &token).await;
            drop_test_schema(control, db, schema).await;
        }
    }
}
