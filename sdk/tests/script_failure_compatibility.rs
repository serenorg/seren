use serde_json::{Value, json};

fn held_owner() -> Value {
    json!({
        "id": "00000000-0000-0000-0000-000000009002",
        "organization_id": "00000000-0000-0000-0000-000000000001",
        "name": "Hired Employee",
        "spend_limits": {
            "model_paid_by_owner": false,
            "per_task_atomic": 2000000,
            "per_day_atomic": 10000000,
            "day_timezone": "UTC",
            "defaults": {
                "per_task_atomic": 2000000,
                "per_day_atomic": 10000000
            },
            "run_kinds": [
                {
                    "key": "run",
                    "name": "Run",
                    "charge": "fee",
                    "triggers": [
                        "hire_cron",
                        "schedule",
                        "chat",
                        "webhook",
                        "api"
                    ],
                    "amount": {
                        "atomic": 500000,
                        "usd": "$0.50"
                    },
                    "expected_cost_atomic": 300000
                }
            ]
        },
        "skill_slug": "managed-hire-0000000000000000000000000000900a",
        "mode": "cron",
        "owned_by_caller": true,
        "platform_managed": true,
        "routine_set_by_hirer": false,
        "serving_fallback": false,
        "status": "running",
        "desired_lifecycle_state": "stopped",
        "template": {
            "slug": "platform-template",
            "display_name": "Platform Template",
            "revision": 3
        },
        "run_kinds": [
            {
                "key": "run",
                "name": "Run",
                "charge": "fee",
                "triggers": [
                    "hire_cron",
                    "schedule",
                    "chat",
                    "webhook",
                    "api"
                ],
                "amount": {
                    "atomic": 500000,
                    "usd": "$0.50"
                },
                "changed_at": null,
                "expected_cost_atomic": 300000
            }
        ],
        "created_at": "2026-09-01T00:00:00Z",
        "updated_at": "2026-09-01T00:00:00Z",
        "paused": "script_failure_limit"
    })
}

#[test]
fn pause_reason_preserves_script_failure_limit() {
    for reason in [
        "mail_connection_revoked",
        "execution_recovery",
        "script_failure_limit",
    ] {
        let decoded: seren::ManagedAgentPauseReason =
            serde_json::from_value(json!(reason)).unwrap();
        assert_eq!(serde_json::to_value(decoded).unwrap(), reason);
        assert_eq!(
            reason
                .parse::<seren::ManagedAgentPauseReason>()
                .unwrap()
                .to_string(),
            reason
        );
    }
    assert!(
        "not_a_pause_reason"
            .parse::<seren::ManagedAgentPauseReason>()
            .is_err()
    );
    assert!(serde_json::from_value::<seren::ManagedAgentPauseReason>(json!(42)).is_err());
}

#[test]
fn held_owner_decodes_without_substituting_the_pause_reason() {
    let owner: seren::ManagedAgentOwnerView = serde_json::from_value(held_owner()).unwrap();
    assert_eq!(
        serde_json::to_value(owner).unwrap()["paused"],
        "script_failure_limit"
    );
}

#[test]
fn held_owner_keeps_its_deployment_union_branches() {
    let wire = held_owner();
    let cloud: seren::CloudDeploymentView = serde_json::from_value(wire.clone()).unwrap();
    assert!(matches!(
        cloud,
        seren::CloudDeploymentView::ManagedAgentOwnerView(_)
    ));
    let managed: seren::ManagedDeploymentReadView = serde_json::from_value(wire.clone()).unwrap();
    assert!(matches!(
        managed,
        seren::ManagedDeploymentReadView::OwnerView(_)
    ));
    let cloud: seren::DataResponseCloudDeploymentView =
        serde_json::from_value(json!({"data": wire})).unwrap();
    assert!(matches!(
        cloud.data,
        seren::DataResponseCloudDeploymentViewData::ManagedAgentOwnerView(_)
    ));
    assert_eq!(
        serde_json::to_value(cloud).unwrap()["data"]["paused"],
        "script_failure_limit"
    );
    let managed: seren::DataResponseManagedDeploymentReadResponse =
        serde_json::from_value(json!({"data": wire})).unwrap();
    assert!(matches!(
        managed.data.deployment,
        seren::ManagedDeploymentReadView::OwnerView(_)
    ));
    assert_eq!(
        serde_json::to_value(managed).unwrap()["data"]["paused"],
        "script_failure_limit"
    );
}

#[test]
fn pause_support_does_not_accept_malformed_deployments_or_request_modes() {
    let mut wire = held_owner();
    wire.as_object_mut().unwrap().remove("template");
    assert!(serde_json::from_value::<seren::ManagedAgentOwnerView>(wire.clone()).is_err());
    assert!(serde_json::from_value::<seren::ManagedDeploymentReadView>(wire).is_err());
    assert!(
        "script_failure_limit"
            .parse::<seren::CloudDeploymentMode>()
            .is_err()
    );
}
