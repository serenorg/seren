use serde_json::json;
use seren::{ApprovalInboxDecisionRequest, Client, ManagedPublisherAllowanceCheck};
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{body_json, method, path, query_param},
};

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
            "browser": {"display": "headless", "max_session_seconds": 60},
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
