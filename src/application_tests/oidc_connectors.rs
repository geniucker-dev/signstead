use super::*;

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
