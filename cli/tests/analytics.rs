use serde_json::json;
use std::process::Command;
use wiremock::matchers::{header, method, path, query_param};
use wiremock::{Mock, MockServer, ResponseTemplate};

#[tokio::test]
async fn analytics_statement_forwards_every_filter_and_prints_json() {
    let server = MockServer::start().await;
    // Synthetic seller organization; no customer identifiers are used.
    let organization_id = "11111111-1111-4111-8111-111111111111";
    let lines = json!({
        "billed_atomic": "1300000",
        "running_cost_atomic": "300000",
        "sales_atomic": "1000000",
        "order_fees_atomic": "0",
        "refunds_atomic": "0",
        "seren_share_atomic": "300000",
        "other_sellers_share_atomic": "0",
        "proceeds_atomic": "700000",
        "proceeds_cash_atomic": "700000",
        "proceeds_promotional_atomic": "0",
        "owner_model_cost_atomic": "0",
        "referral_rewards_atomic": "0",
        "profit_atomic": "700000",
        "sales_from_excluded_accounts_atomic": "0",
        "sales_through_own_publishers_atomic": "0"
    });
    let response = json!({"data": {
        "organization_id": organization_id,
        "timezone": "America/New_York",
        "start": "2026-11-01",
        "end": "2026-11-08",
        "state": "available",
        "reasons": [],
        "rows": [{
            "day": "2026-11-01",
            "product": {
                "key": "managed_agent:example",
                "kind": "managed_agent",
                "id": "example",
                "name": "Example Employee"
            },
            "release": 3,
            "lines": lines
        }],
        "totals": lines
    }});
    Mock::given(method("GET"))
        .and(path(format!(
            "/organizations/{organization_id}/analytics/statement"
        )))
        .and(header("authorization", "Bearer analytics-test"))
        .and(query_param("start", "2026-11-01"))
        .and(query_param("end", "2026-11-08"))
        .and(query_param("timezone", "America/New_York"))
        .and(query_param("product", "managed_agent:example"))
        .and(query_param("release", "3"))
        .and(query_param("by_release", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&server)
        .await;

    let home = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_seren"));
    command
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("APPDATA", home.path())
        .env("NO_COLOR", "1")
        .current_dir(home.path())
        .args([
            "--api-base",
            &server.uri(),
            "--api-key",
            "analytics-test",
            "--profile",
            "analytics-tests",
            "analytics",
            "statement",
            "--organization-id",
            organization_id,
            "--start",
            "2026-11-01",
            "--end",
            "2026-11-08",
            "--timezone",
            "America/New_York",
            "--product",
            "managed_agent:example",
            "--release",
            "3",
            "--by-release",
            "-o",
            "json",
        ]);
    #[cfg(windows)]
    command.env(
        "SystemRoot",
        std::env::var_os("SystemRoot")
            .expect("Windows provides SystemRoot for socket initialization"),
    );
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        response
    );
    server.verify().await;
}

#[tokio::test]
async fn admin_analytics_statement_includes_internal_and_prints_json() {
    let server = MockServer::start().await;
    // Synthetic seller organization; no customer identifiers are used.
    let organization_id = "11111111-1111-4111-8111-111111111111";
    let lines = json!({
        "billed_atomic": "1300000",
        "running_cost_atomic": "300000",
        "sales_atomic": "1000000",
        "order_fees_atomic": "0",
        "refunds_atomic": "0",
        "seren_share_atomic": "300000",
        "other_sellers_share_atomic": "0",
        "proceeds_atomic": "700000",
        "proceeds_cash_atomic": "700000",
        "proceeds_promotional_atomic": "0",
        "owner_model_cost_atomic": "0",
        "referral_rewards_atomic": "0",
        "profit_atomic": "700000",
        "sales_from_excluded_accounts_atomic": "0",
        "sales_through_own_publishers_atomic": "0"
    });
    let response = json!({"data": {
        "organization_id": organization_id,
        "timezone": "America/New_York",
        "start": "2026-11-01",
        "end": "2026-11-08",
        "state": "available",
        "reasons": [],
        "rows": [{
            "day": "2026-11-01",
            "product": {
                "key": "managed_agent:example",
                "kind": "managed_agent",
                "id": "example",
                "name": "Example Employee"
            },
            "release": 3,
            "lines": lines
        }],
        "totals": lines
    }});
    Mock::given(method("GET"))
        .and(path(format!(
            "/admin/organizations/{organization_id}/analytics/statement"
        )))
        .and(header("authorization", "Bearer analytics-test"))
        .and(query_param("start", "2026-11-01"))
        .and(query_param("end", "2026-11-08"))
        .and(query_param("timezone", "America/New_York"))
        .and(query_param("product", "managed_agent:example"))
        .and(query_param("release", "3"))
        .and(query_param("by_release", "true"))
        .and(query_param("include_internal", "true"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&response))
        .expect(1)
        .mount(&server)
        .await;

    let home = tempfile::tempdir().unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_seren"));
    command
        .env_clear()
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path())
        .env("APPDATA", home.path())
        .env("NO_COLOR", "1")
        .current_dir(home.path())
        .args([
            "--api-base",
            &server.uri(),
            "--api-key",
            "analytics-test",
            "--profile",
            "analytics-tests",
            "admin",
            "analytics",
            "statement",
            "--organization-id",
            organization_id,
            "--start",
            "2026-11-01",
            "--end",
            "2026-11-08",
            "--timezone",
            "America/New_York",
            "--product",
            "managed_agent:example",
            "--release",
            "3",
            "--by-release",
            "--include-internal",
            "-o",
            "json",
        ]);
    #[cfg(windows)]
    command.env(
        "SystemRoot",
        std::env::var_os("SystemRoot")
            .expect("Windows provides SystemRoot for socket initialization"),
    );
    let output = tokio::task::spawn_blocking(move || command.output().unwrap())
        .await
        .unwrap();
    assert!(
        output.status.success(),
        "CLI failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty(), "{output:?}");
    assert_eq!(
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap(),
        response
    );
    server.verify().await;
}
