use super::*;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};

const ISSUE: &str = "/api/project/personal-tokens";
const MEMBER_REVOKE: &str = "/api/project/personal-tokens/revoke";
const ADMIN_REVOKE: &str = "/api/project/admin/personal-tokens/revoke";
const RESOURCES: &str = "/api/project/admin/resources";

async fn resource(browser: &Browser, member: Uuid, name: &str, format: &str, email: bool) -> Value {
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
        sqlx::query("INSERT INTO group_members (project_id,group_id,user_id) VALUES ($1,$2,$3)")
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
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM audit_events WHERE project_id=$1 AND action='personal_token.revoked'",
    )
    .bind(project)
    .fetch_one(&db)
    .await
    .unwrap();
    assert_eq!(events, 3);
    assert_eq!(account().await["personal_tokens"], json!([]));
    drop_test_schema(control, db, schema).await;
}

fn verify(token: &str, jwk: &Value, audience: &str) -> jsonwebtoken::errors::Result<Value> {
    let key =
        DecodingKey::from_rsa_components(jwk["n"].as_str().unwrap(), jwk["e"].as_str().unwrap())?;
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
    let reserved: (bool, bool) = sqlx::query_as("SELECT mcp_is_pat_uuid($1),mcp_is_pat_uuid($2)")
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
        app.limit(Some(project), "pat.jwt.project", "").unwrap();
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
                status(
                    &browser
                        .json(
                            Method::POST,
                            "/api/project/recover/finish",
                            json!({
                                "token":link_proof(&recovery),"password":"Recovered-password-2026!"
                            }),
                            "",
                        )
                        .await,
                    StatusCode::NO_CONTENT,
                );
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
