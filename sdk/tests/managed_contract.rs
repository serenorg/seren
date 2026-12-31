use serde_json::json;
use seren::{ApprovalInboxDecisionRequest, Client, ManagedPublisherAllowanceCheck};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path, query_param},
};

#[test]
fn browser_defaults_are_optional_and_strict() {
    for browser in [
        None,
        Some(json!(null)),
        Some(json!({"display": "headed", "max_session_seconds": 600})),
    ] {
        let mut wire = json!({"mode": "job", "model_policy": "balanced", "max_runtime_seconds": 900,
            "network_egress": [], "script_publisher_grants": []});
        if let Some(browser) = browser {
            wire["browser"] = browser;
        }
        let defaults: seren::ManagedAgentTemplateDeployDefaults =
            serde_json::from_value(wire.clone()).unwrap();
        let encoded = serde_json::to_value(defaults).unwrap();
        let test_request: seren::StartManagedAgentTemplateTestRunRequest = serde_json::from_value(json!({
            "source_bundle_id": Uuid::from_u128(2), "message": "Summarize the report", "deploy_defaults": wire
        })).unwrap();
        assert_eq!(
            serde_json::to_value(test_request).unwrap()["deploy_defaults"],
            encoded
        );
        if wire["browser"].is_null() {
            wire.as_object_mut().unwrap().remove("browser");
        }
        assert_eq!(encoded, wire);
        wire["unknown_default"] = json!(true);
        assert!(
            serde_json::from_value::<seren::ManagedAgentTemplateDeployDefaults>(wire)
                .unwrap_err()
                .to_string()
                .contains("unknown field")
        );
    }
}

#[test]
fn browser_access_changes_allow_absent_sides() {
    let browser = json!({"display": "headed", "max_session_seconds": 600});
    for (before, after) in [
        (None, Some(browser.clone())),
        (Some(json!(null)), Some(browser.clone())),
        (Some(browser.clone()), None),
        (Some(browser.clone()), Some(json!(null))),
        (Some(browser.clone()), Some(browser.clone())),
        (None, None),
    ] {
        let mut wire = json!({"change": "browser_changed"});
        if let Some(before) = before {
            wire["before"] = before;
        }
        if let Some(after) = after {
            wire["after"] = after;
        }
        let change: seren::TemplateAccessChange = serde_json::from_value(wire.clone()).unwrap();
        let encoded = serde_json::to_value(change).unwrap();
        for side in ["before", "after"] {
            if wire[side].is_null() {
                assert!(encoded.get(side).is_none());
            } else {
                assert_eq!(encoded[side], wire[side]);
            }
        }
    }
}

#[tokio::test]
async fn standing_approval_preserves_exact_lease_and_entry_identity() {
    let server = MockServer::start().await;
    let entry_id = "review/42";
    let body = json!({
        "decision": "allow_always",
        "comment": "Allow the reviewed operation three times.",
        "lease": {
            "action": "create_record",
            "capability": {"kind": "specific", "actions": ["create_record"]},
            "expiry": "2026-11-01T00:00:00Z",
            "use_budget": 3
        }
    });
    let request: ApprovalInboxDecisionRequest = serde_json::from_value(body.clone()).unwrap();
    Mock::given(method("POST"))
        .and(path(
            "/publishers/seren-cloud/inbox/approvals/review%2F42/decide",
        ))
        .and(body_json(body))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"entry_id": entry_id, "decision_state": "approved"}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let response = Client::new(&server.uri())
        .unwrap()
        .seren_cloud_approval_inbox_decide(entry_id, &request)
        .await
        .unwrap()
        .into_inner();
    assert_eq!(response.data.entry_id, entry_id);
    assert_eq!(
        serde_json::to_value(response.data.decision_state).unwrap(),
        "approved"
    );
    server.verify().await;
}

#[tokio::test]
async fn allowance_check_preserves_publisher_operation_arguments_and_denial() {
    for wire in [
        json!({"publisher_slug": "seren-notes", "operation_id": "create_note"}),
        json!({
            "publisher_slug": "google-drive",
            "operation_id": "post_files_permissions",
            "arguments": {"emailAddress": "colleague@example.com", "role": "reader"}
        }),
    ] {
        let server = MockServer::start().await;
        let deployment_id = Uuid::new_v4();
        let request: ManagedPublisherAllowanceCheck = serde_json::from_value(wire.clone()).unwrap();
        Mock::given(method("POST"))
            .and(path(format!(
                "/publishers/seren-agent/deployments/{deployment_id}/allowances/check"
            )))
            .and(body_json(wire))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"data": {"allowed": false}})),
            )
            .expect(1)
            .mount(&server)
            .await;

        let response = Client::new(&server.uri())
            .unwrap()
            .seren_agent_check_managed_publisher_allowance(&deployment_id, &request)
            .await
            .unwrap()
            .into_inner();
        assert!(!response.data.allowed);
        server.verify().await;
    }
}

#[tokio::test]
async fn access_list_decodes_owner_reason_and_cursor() {
    let server = MockServer::start().await;
    let deployment_id = Uuid::new_v4();
    let request_id = Uuid::new_v4();
    let wire = json!({
        "data": {
            "entries": [{
                "id": request_id,
                "publisher_id": Uuid::new_v4(),
                "publisher_slug": "seren-notes",
                "kind": "api_key",
                "state": "pending",
                "created_at": "2026-10-03T12:00:00Z",
                "reason": "Save the owner's reviewed notes.",
                "conversation_id": "owner-chat",
                "session_id": Uuid::new_v4(),
                "execution_id": "run-42"
            }],
            "next_cursor": "next-page"
        }
    });
    Mock::given(method("GET"))
        .and(path(format!(
            "/publishers/seren-agent/deployments/{deployment_id}/access"
        )))
        .and(query_param("cursor", "previous-page"))
        .and(query_param("limit", "5"))
        .respond_with(ResponseTemplate::new(200).set_body_json(wire.clone()))
        .expect(1)
        .mount(&server)
        .await;

    let response = Client::new(&server.uri())
        .unwrap()
        .seren_agent_list_managed_agent_publisher_access_requests(
            &deployment_id,
            Some("previous-page"),
            std::num::NonZeroU32::new(5),
        )
        .await
        .unwrap()
        .into_inner();
    let decoded = serde_json::to_value(response).unwrap();
    assert_eq!(decoded["data"]["next_cursor"], wire["data"]["next_cursor"]);
    for (field, value) in wire["data"]["entries"][0].as_object().unwrap() {
        assert_eq!(&decoded["data"]["entries"][0][field], value, "{field}");
    }
    server.verify().await;
}

#[test]
fn guarded_purchase_rule_keeps_a_ringana_checkout() {
    let wire = json!({
        "host": "a.ringana.us",
        "method": "POST",
        "path_pattern": "/orders",
        "checkout": "ringana"
    });
    let rule: seren::GuardedPurchaseRule = serde_json::from_value(wire.clone()).unwrap();
    let encoded = serde_json::to_value(rule).unwrap();
    assert_eq!(encoded["checkout"], "ringana");
    for field in ["host", "method", "path_pattern"] {
        assert_eq!(encoded[field], wire[field]);
    }
}

#[tokio::test]
async fn template_files_guardrails_survive_read_edit_release() {
    for guardrails in [
        None,
        Some(json!([
            {"name": "output-format", "target": "output", "validator": {"kind": "regex", "pattern": "^Report:"}, "on_fail": "block", "human_inbox": true, "max_retries": 2},
            {"name": "quality", "target": "output", "validator": {"kind": "llm_judge", "prompt": "Check evidence", "model": "judge"}, "on_fail": "retry"},
            {"name": "custom", "target": "tool_output", "tool": "query", "validator": {"kind": "custom_fn", "function_ref": "checks.validate"}, "on_fail": "human"}
        ])),
    ] {
        let server = MockServer::start().await;
        let organization_id = Uuid::from_u128(42);
        let mut defaults = json!({
            "mode": "job", "model_policy": "balanced", "max_runtime_seconds": 300,
            "network_egress": [], "script_publisher_grants": []
        });
        if let Some(policies) = &guardrails {
            defaults["guardrails"] = policies.clone();
        }
        Mock::given(method("GET"))
            .and(path(format!("/organizations/{organization_id}/templates/example/files")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                "revision": 48, "source_bundle_sha256": "a".repeat(64),
                "bundle": {"instructions": [{"kind": "skill", "path": "SKILL.md", "content": "Report:"}], "assets": []},
                "deploy_defaults": defaults
            }})))
            .expect(1).mount(&server).await;
        let client = Client::new(&server.uri()).unwrap();
        let files = client
            .get_managed_agent_template_files(&organization_id, "example")
            .await
            .unwrap()
            .into_inner();
        let read = serde_json::to_value(&files).unwrap();
        if let Some(policies) = &guardrails {
            assert_eq!(&read["data"]["deploy_defaults"]["guardrails"], policies);
        } else {
            assert!(read["data"]["deploy_defaults"].get("guardrails").is_none());
        }
        let mut unsupported = read["data"]["deploy_defaults"].clone();
        unsupported["unsupported_default"] = json!(true);
        let error =
            serde_json::from_value::<seren::ManagedAgentTemplateDeployDefaults>(unsupported)
                .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("unknown field `unsupported_default`")
        );
        if guardrails.is_some() {
            let mut unsupported = read["data"]["deploy_defaults"].clone();
            unsupported["guardrails"][0]["unsupported_policy"] = json!(true);
            assert!(
                serde_json::from_value::<seren::ManagedAgentTemplateDeployDefaults>(unsupported)
                    .is_err()
            );
        }
        let mut edited = read["data"]["deploy_defaults"].clone();
        edited["max_runtime_seconds"] = json!(600);
        let wire = json!({"display_name": "Example", "source_bundle_id": Uuid::from_u128(43),
            "source_commit_sha": "b".repeat(40), "listed": true, "deploy_defaults": edited});
        let request: seren::PublishManagedAgentTemplateReleaseRequest =
            serde_json::from_value(wire.clone()).unwrap();
        Mock::given(method("POST"))
            .and(path(format!(
                "/organizations/{organization_id}/templates/example/releases"
            )))
            .and(body_json(wire))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                "slug": "example", "revision": 49, "created": false, "revision_added": true,
                "active": true, "listed": true, "review_state": "approved", "providers": []
            }})))
            .expect(1)
            .mount(&server)
            .await;
        client
            .publish_managed_agent_template_release(&organization_id, "example", &request)
            .await
            .unwrap();
        server.verify().await;
    }
}

#[tokio::test]
async fn refreshed_multipart_upload_preserves_file_authentication_and_errors() {
    use wiremock::matchers::{body_string_contains, header};
    let organization_id = Uuid::from_u128(91);
    for status in [200, 403, 413] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!("/organizations/{organization_id}/avatar")))
            .and(header("authorization", "Bearer owner-key"))
            .and(body_string_contains(
                "name=\"file\"; filename=\"picture.png\"",
            ))
            .and(body_string_contains("synthetic-image"))
            .respond_with(
                ResponseTemplate::new(status)
                    .set_body_json(json!({"data": {"avatar_url": "/picture.png"}})),
            )
            .expect(1)
            .mount(&server)
            .await;
        let client =
            Client::from_config(&seren::ClientConfig::new("owner-key").with_base_url(server.uri()))
                .unwrap();
        let result = client
            .upload_organization_avatar(
                &organization_id,
                "picture.png",
                b"synthetic-image".to_vec(),
            )
            .await;
        if status == 200 {
            assert_eq!(result.unwrap().data.avatar_url, "/picture.png");
        } else {
            assert_eq!(result.unwrap_err().status().unwrap().as_u16(), status);
        }
        server.verify().await;
    }
}

#[tokio::test]
async fn refreshed_optional_json_operations_preserve_both_successes_and_refusals() {
    let organization_id = Uuid::from_u128(91);
    let conversation_id = Uuid::from_u128(92);
    let files = json!({"data": {"display_name": "Example", "revision": 1,
        "source_bundle_sha256": "a".repeat(64), "bundle": {"instructions": [{"kind": "skill", "path": "SKILL.md", "content": "# Example"}], "assets": []},
        "deploy_defaults": {"mode": "job", "model_policy": "balanced", "max_runtime_seconds": 300,
            "network_egress": [], "script_publisher_grants": []}}});
    for status in [200, 204, 403] {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path(format!(
                "/organizations/{organization_id}/templates/team%2Fexample/source-files"
            )))
            .and(query_param("known_revision", "1"))
            .respond_with(if status == 204 {
                ResponseTemplate::new(status)
            } else {
                ResponseTemplate::new(status).set_body_json(&files)
            })
            .expect(1)
            .mount(&server)
            .await;
        let result = Client::new(&server.uri())
            .unwrap()
            .get_managed_agent_template_source_files(&organization_id, "team/example", Some(1))
            .await;
        match status {
            200 => assert_eq!(
                serde_json::to_value(result.unwrap().unwrap().into_inner()).unwrap()["data"]["display_name"],
                "Example"
            ),
            204 => assert!(result.unwrap().is_none()),
            _ => assert_eq!(result.unwrap_err().status().unwrap().as_u16(), status),
        }
        server.verify().await;
    }
    for status in [202, 204, 403] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path(format!(
                "/service/private-memory/{organization_id}/{conversation_id}/capture"
            )))
            .and(body_json(json!({"text": "A private note"})))
            .respond_with(if status == 204 {
                ResponseTemplate::new(status)
            } else {
                ResponseTemplate::new(status).set_body_json(json!({"data": {"accepted": true}}))
            })
            .expect(1)
            .mount(&server)
            .await;
        let result = Client::new(&server.uri())
            .unwrap()
            .execute_participant_memory_runtime_operation(
                &organization_id,
                &conversation_id,
                "capture",
                &json!({"text": "A private note"}),
            )
            .await;
        match status {
            202 => assert_eq!(result.unwrap().unwrap().data["accepted"], true),
            204 => assert!(result.unwrap().is_none()),
            _ => assert_eq!(result.unwrap_err().status().unwrap().as_u16(), status),
        }
        server.verify().await;
    }
}

#[tokio::test]
async fn refreshed_merchant_read_methods_keep_distinct_paths() {
    let id = Uuid::from_u128(91);
    let server = MockServer::start().await;
    for suffix in [format!("associates/{id}"), format!("sale-invoices/{id}")] {
        Mock::given(method("GET"))
            .and(path(format!("/managed-agent-merchants/{id}/{suffix}")))
            .respond_with(ResponseTemplate::new(403))
            .expect(1)
            .mount(&server)
            .await;
    }
    let client = Client::new(&server.uri()).unwrap();
    assert_eq!(
        client
            .get_managed_agent_merchant_associate(&id, &id)
            .await
            .unwrap_err()
            .status()
            .unwrap()
            .as_u16(),
        403
    );
    assert_eq!(
        client
            .get_managed_agent_merchant_sale_invoice(&id, &id)
            .await
            .unwrap_err()
            .status()
            .unwrap()
            .as_u16(),
        403
    );
    server.verify().await;
}

#[test]
fn refreshed_handwritten_requests_keep_optional_fields_and_null_resets() {
    for field in [
        "files_withheld_templates",
        "first_release_approved_templates",
        "proposes_only_templates",
        "profile_approved_templates",
    ] {
        for value in [json!([]), json!(["analyst"])] {
            let wire = json!({field: value});
            let request: seren::UpdateManagedAgentReleaseSourceRequest =
                serde_json::from_value(wire.clone()).unwrap();
            assert_eq!(serde_json::to_value(request).unwrap(), wire);
        }
        let request: seren::UpdateManagedAgentReleaseSourceRequest =
            serde_json::from_value(json!({field: null})).unwrap();
        assert_eq!(serde_json::to_value(request).unwrap(), json!({}));
    }
    for wire in [
        json!({}),
        json!({"userinfo_name_path": null}),
        json!({"userinfo_name_path": "/account/name"}),
    ] {
        let request: seren::UpdateOAuthProviderRequest =
            serde_json::from_value(wire.clone()).unwrap();
        assert_eq!(serde_json::to_value(request).unwrap(), wire);
    }
    assert!(
        serde_json::from_value::<seren::UpdateOAuthProviderRequest>(
            json!({"userinfo_name_path": 42})
        )
        .is_err()
    );
}
