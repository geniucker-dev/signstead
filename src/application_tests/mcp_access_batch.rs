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

async fn replace(browser: &Browser, resource: &Value, kind: &str, subject: Uuid, scopes: &[&str]) {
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
