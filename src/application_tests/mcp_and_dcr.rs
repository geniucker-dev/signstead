use super::*;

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
        json!([
            "openid",
            "profile",
            "email",
            "notes:read",
            "notes:write",
            "offline_access"
        ])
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
        ("/oauth/userinfo", "GET"),
        ("/oauth/userinfo", "POST"),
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
            if path == "/oauth/userinfo" {
                "GET, POST, OPTIONS".into()
            } else {
                format!("{method}, OPTIONS")
            }
        );
        assert_eq!(
            response.headers()[header::ACCESS_CONTROL_ALLOW_HEADERS],
            "authorization, content-type, mcp-protocol-version"
        );
    }
    for method in [Method::GET, Method::POST] {
        let response = browser
            .request(
                method,
                "/oauth/userinfo",
                None,
                "",
                Some("https://inspector.example.org"),
                false,
            )
            .await;
        status(&response, StatusCode::UNAUTHORIZED);
        assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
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
            Method::PATCH,
            hidden_path.clone(),
            json!({"revision":unused_revision,"resource_grants":[{"resource_id":resource_id,"scopes":["docs:read"],"allow_offline":false}]}),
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

#[tokio::test]
async fn invalid_revocation_credentials_only_take_a_shared_project_lock() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, _) = oauth_test_project(&db).await;
    let (website, resource) = create_revealable_pair(&browser).await;
    let mut reader = db.begin().await.unwrap();
    sqlx::query("SELECT id FROM projects WHERE id=$1 FOR SHARE")
        .bind(project)
        .execute(&mut *reader)
        .await
        .unwrap();
    for client in [&website, &resource] {
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            browser.basic_form(
                "/oauth/revoke",
                client["id"].as_str().unwrap().parse().unwrap(),
                "wrong-secret",
                &[("token", "test-token")],
            ),
        )
        .await
        .expect("invalid revocation should complete under a shared project lock");
        assert_eq!(
            json(response, StatusCode::UNAUTHORIZED).await["error"],
            "invalid_client"
        );
    }
    reader.commit().await.unwrap();
    drop_test_schema(control, db, schema).await;
}
