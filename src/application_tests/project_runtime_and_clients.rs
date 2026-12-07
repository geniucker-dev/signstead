use super::*;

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
async fn console_passkey_reads_and_starts_share_the_authority_lock() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let user = Uuid::new_v4();
    let proof = security::token();
    sqlx::query("INSERT INTO console_users (id,email,password_hash) VALUES ($1,$2,'unused')")
        .bind(user)
        .bind(NEW_INSTANCE_ADMIN)
        .execute(&db)
        .await
        .unwrap();
    sqlx::query("INSERT INTO console_sessions (user_id,digest) VALUES ($1,$2)")
        .bind(user)
        .bind(security::digest(&proof))
        .execute(&db)
        .await
        .unwrap();
    let app = oauth_test_app(&db).await;
    let browser = Browser {
        router: passkeys::router("/api/console")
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
    let mut reader = db.begin().await.unwrap();
    console::authority_lock(&mut reader, false).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        status(
            &browser.get("/api/console/passkeys", "").await,
            StatusCode::OK,
        );
        status(
            &browser
                .json(
                    Method::POST,
                    "/api/console/passkeys/assert/start",
                    json!({}),
                    "",
                )
                .await,
            StatusCode::OK,
        );
    })
    .await
    .expect("console passkey reads and starts should complete under a shared authority lock");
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

#[tokio::test]
async fn session_activity_is_throttled_and_prune_preserves_live_sessions() {
    let Some((control, db, schema)) = test_database().await else {
        return;
    };
    MIGRATOR.run(&db).await.unwrap();
    let (browser, project, member) = oauth_test_project(&db).await;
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

    let snapshots = async || {
        let mut states = Vec::new();
        for (browser, route) in [
            (&browser, "/api/project/account"),
            (&browser, "/api/project/admin/workspace"),
            (&instance, "/api/console/projects"),
        ] {
            let snapshot = json(browser.get(route, "").await, StatusCode::OK).await;
            states.push(snapshot["has_passkeys"].as_bool().unwrap());
        }
        states
    };
    let other_project = Uuid::new_v4();
    let other_user = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO projects (id,name,host,state,issuer,probe,activated_at)
         VALUES ($1,'Other project','other.example.org','active','https://other.example.org','',clock_timestamp())",
    )
    .bind(other_project)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO project_users (project_id,id,email,password_hash,role)
         VALUES ($1,$2,'other@example.org','unused','admin'),
                ($3,$4,'same@example.org','unused','admin'),
                ($1,$5,'console-owner@example.org','unused','admin')",
    )
    .bind(project)
    .bind(other_user)
    .bind(other_project)
    .bind(member)
    .bind(console_user)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO console_users (id,email,password_hash)
         VALUES ($1,'other@example.org','unused')",
    )
    .bind(other_user)
    .execute(&db)
    .await
    .unwrap();

    let add_key = async |scope: Option<Uuid>, rp: &str, user| {
        let id = Uuid::new_v4();
        sqlx::query(
            "INSERT INTO passkeys (id,project_id,user_id,rp,credential_id,credential,name)
             VALUES ($1,$2,$3,$4,$5,'{}','Test key')",
        )
        .bind(id)
        .bind(scope)
        .bind(user)
        .bind(rp)
        .bind(id.as_bytes().as_slice())
        .execute(&db)
        .await
        .unwrap();
        id
    };
    assert_eq!(snapshots().await, [false, false, false]);
    add_key(Some(project), LOGIN, other_user).await;
    add_key(Some(other_project), LOGIN, member).await;
    add_key(Some(project), ADMIN, member).await;
    add_key(Some(project), ADMIN, console_user).await;
    add_key(None, ADMIN, other_user).await;
    add_key(None, LOGIN, console_user).await;
    assert_eq!(snapshots().await, [false, false, false]);
    let project_key = add_key(Some(project), LOGIN, member).await;
    assert_eq!(snapshots().await, [true, true, false]);
    let console_key = add_key(None, ADMIN, console_user).await;
    assert_eq!(snapshots().await, [true, true, true]);
    sqlx::query("DELETE FROM passkeys WHERE id IN ($1,$2)")
        .bind(project_key)
        .bind(console_key)
        .execute(&db)
        .await
        .unwrap();
    assert_eq!(snapshots().await, [false, false, false]);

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
