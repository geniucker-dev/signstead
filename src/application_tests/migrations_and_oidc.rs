use super::domains_and_handoff::{claim_upgraded_console_invites, handoff_and_authority};
use super::*;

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
            "WITH target_indexes AS MATERIALIZED (
                 SELECT indexrelid
                 FROM pg_catalog.pg_index
                 WHERE indrelid = pg_catalog.to_regclass($1)
             )
             SELECT count(*)
             FROM target_indexes
             WHERE pg_catalog.pg_get_indexdef(indexrelid) LIKE $2",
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
