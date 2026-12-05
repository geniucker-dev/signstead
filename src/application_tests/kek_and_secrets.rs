use super::*;
use sqlx::Connection;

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
    let lock_key = (Uuid::new_v4().as_u128() as i64 & i64::MAX) | (1_i64 << 62);
    sqlx::raw_sql(&format!(
        "CREATE FUNCTION pause_resource_update() RETURNS trigger LANGUAGE plpgsql AS $$
           BEGIN PERFORM pg_advisory_xact_lock({lock_key}); RETURN NEW; END $$;
         CREATE TRIGGER pause_resource_update BEFORE UPDATE ON api_resources
           FOR EACH ROW EXECUTE FUNCTION pause_resource_update();",
    ))
    .execute(&db)
    .await
    .unwrap();
    let mut gate = control.acquire().await.unwrap().detach();
    let gate_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid() FROM pg_advisory_lock($1)")
        .bind(lock_key)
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
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(lock_key)
            .execute(&mut gate)
            .await
            .unwrap();
        gate.close().await.unwrap();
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
        sqlx::query("SELECT pg_advisory_unlock($1)")
            .bind(lock_key)
            .execute(&mut gate)
            .await
            .unwrap();
        gate.close().await.unwrap();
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
