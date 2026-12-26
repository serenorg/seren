use serde_json::json;
use uuid::Uuid;
use wiremock::{
    Mock, MockServer, ResponseTemplate,
    matchers::{method, path},
};

/// Core and Cloud publish same-named schemas with fewer or different fields.
#[test]
fn participant_browser_links_keep_the_passwords_fields() {
    let id = Uuid::from_u128(1);
    let wire = json!({
        "link": {
            "code": "synthetic-code",
            "deployment_id": id,
            "alias": "shop",
            "hosts": ["shop.example"],
            "name": "Shop",
            "kind": "login",
            "purpose": "save",
            "expires_at": "2030-01-01T00:00:00Z"
        },
        "grant": {
            "id": id,
            "state": "pending",
            "approval_deadline": 1_893_456_000,
            "consent_text": "Synthetic consent",
            "allow_one_time_code_setup": true,
            "registered_login": true,
            "binding": {
                "setup_id": id,
                "organization_id": id,
                "owner_user_id": id,
                "deployment_id": id,
                "agent_identity_id": id,
                "managed_agent_name": "Synthetic Employee",
                "alias": "shop",
                "allowed_hosts": ["shop.example"],
                "browser_kem_public_key": "synthetic-public-key",
                "source": "browser_use",
                "participant": {
                    "relationship_id": id,
                    "conversation_id": "synthetic-conversation",
                    "revocation_generation": 3,
                    "kind": "login"
                }
            }
        }
    });

    let response: seren::DataResponseParticipantBrowserLink =
        serde_json::from_value(json!({ "data": wire })).unwrap();
    let link: seren::PasswordsParticipantBrowserLink = response.data;
    let grant: seren::PasswordsDataResponseBrowserGrant =
        serde_json::from_value(json!({ "data": wire["grant"] })).unwrap();
    let grant: seren::PasswordsBrowserGrant = grant.data;
    assert_eq!(
        serde_json::to_value(grant).unwrap()["registered_login"],
        true
    );
    let encoded = serde_json::to_value(link).unwrap();

    assert_eq!(
        encoded["grant"]["binding"]["participant"],
        wire["grant"]["binding"]["participant"]
    );
    assert_eq!(encoded["grant"]["binding"]["source"], "browser_use");
    assert_eq!(encoded["grant"]["allow_one_time_code_setup"], true);
    assert_eq!(encoded["grant"]["registered_login"], true);
    assert_eq!(encoded["link"]["deployment_id"], json!(id));
}

#[test]
fn consent_accepts_a_null_summary_and_open_method_names() {
    let id = Uuid::from_u128(1);
    let mut consent = json!({
        "id": id,
        "binding": {
            "setup_id": id,
            "grant_id": id,
            "organization_id": id,
            "owner_user_id": id,
            "deployment_id": id,
            "deployment_revision_id": id,
            "publisher_id": id,
            "publisher_slug": "example",
            "provider_id": id,
            "connection_id": id
        },
        "summary": null,
        "scope": "publisher_connection",
        "state": "pending",
        "approval_deadline": 1_893_456_000
    });
    let old: seren::PublisherConnectionConsent = serde_json::from_value(consent.clone()).unwrap();
    assert!(old.summary.is_none());
    let mut decided = consent.clone();
    decided["state"] = json!("approved");
    decided["completion"] = json!({"state": "completed", "grant_state": "active"});
    let outcome: seren::PublisherConnectionConsentOutcome =
        serde_json::from_value(decided).unwrap();
    assert!(outcome.summary.is_none());

    consent["summary"] = json!({
        "employee_name": "Assistant",
        "hire_name": "Test",
        "publisher_name": "Example",
        "reads": false,
        "writes": [{"operation_id": "copy", "method": "COPY", "path": "/files"}]
    });
    let response: seren::PublisherConnectionConsent = serde_json::from_value(consent).unwrap();
    assert_eq!(response.summary.unwrap().writes[0].method, "COPY");
}

#[tokio::test]
async fn key_approval_stops_before_requesting_a_copy_context() {
    let server = MockServer::start().await;
    let id = Uuid::from_u128(1);
    Mock::given(method("GET"))
        .and(path(format!("/publishers/seren-passwords/approvals/{id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "data": {"status": 200, "body": {"data": {
                "request_id": id,
                "requesting_identity_id": Uuid::from_u128(2),
                "target_kind": "copy",
                "target_id": null,
                "status": "pending",
                "created_at": "2030-01-01T00:00:00Z",
                "expires_at": "2999-01-01T00:15:00Z"
            }}}
        })))
        .expect(1)
        .mount(&server)
        .await;

    let client = seren::Client::new(&server.uri()).unwrap();
    assert!(matches!(
        client.password_key_approval_context(id).await,
        Err(seren::PasswordKeyApprovalError::CopyRequest)
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn key_approval_stops_after_the_deadline_while_the_status_is_pending() {
    let server = MockServer::start().await;
    let id = Uuid::from_u128(1);
    Mock::given(method("GET"))
        .and(path(format!("/publishers/seren-passwords/approvals/{id}")))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
            "request_id": id,
            "requesting_identity_id": Uuid::from_u128(2),
            "target_kind": "item",
            "target_id": Uuid::from_u128(3),
            "status": "pending",
            "created_at": "2020-01-01T00:00:00Z",
            "expires_at": "2020-01-01T00:15:00Z"
        }})))
        .expect(1)
        .mount(&server)
        .await;

    let client = seren::Client::new(&server.uri()).unwrap();
    assert!(matches!(
        client.password_key_approval_context(id).await,
        Err(seren::PasswordKeyApprovalError::NotPending)
    ));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

#[tokio::test]
async fn key_approval_checks_the_item_returned_in_the_context() {
    let server = MockServer::start().await;
    let id = Uuid::from_u128(1);
    let item = Uuid::from_u128(2);
    let endpoint = format!("/publishers/seren-passwords/approvals/{id}");
    Mock::given(method("GET"))
        .and(path(endpoint.clone()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
            "request_id": id,
            "requesting_identity_id": Uuid::from_u128(3),
            "target_kind": "item",
            "target_id": item,
            "status": "pending",
            "created_at": "2030-01-01T00:00:00Z",
            "expires_at": "2999-01-01T00:15:00Z"
        }})))
        .expect(2)
        .mount(&server)
        .await;

    let client = seren::Client::new(&server.uri()).unwrap();
    for returned_item in [item, Uuid::from_u128(4)] {
        Mock::given(method("GET"))
            .and(path(format!("{endpoint}/approve-context")))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": {
                "target_kind": "item",
                "item_id": returned_item,
                "vault_id": Uuid::from_u128(5),
                "content_key_wrap": "synthetic-wrap",
                "requester_kem_public_key": "synthetic-public-key",
                "approver_wrapped_vault_key": "synthetic-vault-wrap"
            }})))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        let result = client.password_key_approval_context(id).await;
        if returned_item == item {
            assert_eq!(result.unwrap().item_id, Some(item));
        } else {
            assert!(matches!(
                result,
                Err(seren::PasswordKeyApprovalError::TargetMismatch)
            ));
        }
    }
}

#[tokio::test]
async fn attachment_create_decodes_flattened_metadata_and_parent_revision() {
    let server = MockServer::start().await;
    let vault = Uuid::from_u128(1);
    let item = Uuid::from_u128(2);
    let attachment = Uuid::from_u128(3);
    let request = seren::CreateAttachmentRequest {
        attachment_id: attachment,
        blob: "Yg==".into(),
        filename_ciphertext: "Zg==".into(),
        content_type_ciphertext: "Yw==".into(),
        digest_ciphertext: Some("ZA==".into()),
        wrapped_content_key: "aw==".into(),
    };
    let mut metadata = json!(request);
    metadata.as_object_mut().unwrap().remove("blob");
    metadata["item_id"] = json!(item);
    metadata["size_bytes"] = json!(1);
    metadata["created_at"] = json!("2030-01-01T00:00:00Z");
    metadata["item_updated_at"] = json!("2029-12-31T23:59:00Z");
    Mock::given(method("POST"))
        .and(path(format!(
            "/publishers/seren-passwords/vaults/{vault}/items/{item}/attachments"
        )))
        .and(wiremock::matchers::body_json(&request))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({"data": metadata})))
        .expect(1)
        .mount(&server)
        .await;

    let client = seren::Client::new(&server.uri()).unwrap();
    let created = client
        .attachment_create(&vault, &item, None, &request)
        .await
        .unwrap()
        .into_inner()
        .data;
    assert_eq!(created.attachment_id, attachment);
    assert_eq!(created.item_id, item);
    assert_eq!(created.digest_ciphertext, request.digest_ciphertext);
    assert_eq!(created.item_updated_at.to_string(), "2029-12-31T23:59:00Z");
}
