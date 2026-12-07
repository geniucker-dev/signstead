use super::*;

const ADMIN_PASSWORD: &str = "project test administration passphrase";
const PEER_EMAIL: &str = "peer@example.org";
const INVITE_PREVIEW: &str = "/api/project/invite";
const RECOVERY_PREVIEW: &str = "/api/project/recover";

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

pub(super) async fn claim_upgraded_console_invites(
    db: &PgPool,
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
    let existing_invite = post_json(
        instance,
        "/api/console/administrators/invite",
        json!({"email":NEW_INSTANCE_ADMIN}),
        StatusCode::OK,
    )
    .await;
    let mut replacement = Browser {
        session: String::new(),
        ..anonymous.clone()
    };
    let login = replacement
        .json(
            Method::POST,
            "/api/console/login",
            json!({"email":NEW_INSTANCE_ADMIN,"password":ADMIN_PASSWORD}),
            "",
        )
        .await;
    status(&login, StatusCode::NO_CONTENT);
    let login_session = login.headers()["x-signstead-session-id"].to_str().unwrap();
    replacement.session = session_cookie(&login);
    let replacement_listing = json(
        replacement.get("/api/console/projects", "").await,
        StatusCode::OK,
    )
    .await;
    assert_eq!(replacement_listing["current_session_id"], login_session);
    let replacement_id = Uuid::parse_str(login_session).unwrap();
    sqlx::query(
        "UPDATE console_sessions SET authenticated_at=clock_timestamp()-interval '11 minutes'
         WHERE id=$1",
    )
    .bind(replacement_id)
    .execute(db)
    .await
    .unwrap();
    let invite_token = link_proof(&existing_invite);
    assert_eq!(
        post_json(
            &replacement,
            accept,
            json!({"token":invite_token,"current_session_id":listing["current_session_id"]}),
            StatusCode::CONFLICT,
        )
        .await["error"],
        "security_session_changed"
    );
    assert_eq!(
        post_json(
            &replacement,
            accept,
            json!({"token":invite_token,"current_session_id":login_session}),
            StatusCode::BAD_REQUEST,
        )
        .await["error"],
        "recent_login_required"
    );
    sqlx::query("UPDATE console_sessions SET authenticated_at=clock_timestamp() WHERE id=$1")
        .bind(replacement_id)
        .execute(db)
        .await
        .unwrap();
    status(
        &replacement
            .json(
                Method::POST,
                accept,
                json!({"token":invite_token,"current_session_id":login_session}),
                "",
            )
            .await,
        StatusCode::NO_CONTENT,
    );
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
    let endpoint = "/api/project/admin/invite";
    for body in [
        json!({"emails":["missing-request@example.org"]}),
        json!({"request_id":Uuid::new_v4()}),
    ] {
        assert_eq!(
            post_json(issuer, endpoint, body, StatusCode::BAD_REQUEST).await["error"],
            "invalid_invite_batch"
        );
    }
    status(
        &issuer
            .json(
                Method::POST,
                endpoint,
                json!({"email":"legacy@example.org"}),
                "",
            )
            .await,
        StatusCode::UNPROCESSABLE_ENTITY,
    );
    let mut links = Vec::new();
    for (email, role) in [
        ("coadmin@example.org", "admin"),
        ("invitee@example.org", "member"),
    ] {
        let invitation = post_json(
            issuer,
            endpoint,
            json!({"emails":[email],"request_id":Uuid::new_v4(),"duration_days":7,"role":role}),
            StatusCode::OK,
        )
        .await;
        links.push((INVITE_PREVIEW, invitation["links"][0].clone()));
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

pub(super) async fn handoff_and_authority(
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
    let member_payload =
        || json!({"emails":[target_email],"request_id":Uuid::new_v4(),"role":"member"});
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
            post_json(invalid, &invite, member_payload(), StatusCode::CONFLICT).await["error"],
            "security_session_changed"
        );
    }
    let peer_invite = post_json(&manager, &invite, member_payload(), StatusCode::OK).await;
    let peer_signup = anonymous
        .json(
            Method::POST,
            "/api/project/invite/accept",
            json!({
                "token":link_proof(&peer_invite["links"][0]),"password":ADMIN_PASSWORD,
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

    let replace = post_json(&manager, &invite, member_payload(), StatusCode::OK).await;
    let emergency = post_json(
        instance,
        &endpoint,
        json!({
            "email":target_email,"request_id":Uuid::new_v4(),"replace_invite_id":replace["links"][0]["id"],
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
    let ordinary = post_json(&manager, &invite, member_payload(), StatusCode::OK).await;
    let ordinary_accept = anonymous
        .json(
            Method::POST,
            "/api/project/invite/accept",
            issue_password(&ordinary["links"][0]),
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
