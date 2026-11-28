use std::io::Write;

use anyhow::Result;
use clap::{Args, Subcommand};
use futures_util::TryStreamExt;
use uuid::Uuid;

use crate::CommandContext;

#[derive(Subcommand)]
pub enum AdminAction {
    /// Read platform-admin analytics reports
    Analytics {
        #[command(subcommand)]
        action: AdminAnalyticsAction,
    },
}

#[derive(Subcommand)]
pub enum AdminAnalyticsAction {
    /// List an organization's products and default report time zone
    Products {
        #[arg(long)]
        organization_id: Uuid,
        #[arg(long)]
        include_internal: bool,
    },
    /// Read money by day and product
    Statement(ReleaseReportArgs),
    /// Read customer and usage counts by day and product
    Customers(ReleaseReportArgs),
    /// Read Employee visits by day and source
    Visits {
        #[command(flatten)]
        report: ReportArgs,
        #[arg(long)]
        source: Option<seren::VisitSource>,
    },
    /// Read sellers ordered by sales, largest first
    Sellers {
        #[arg(long)]
        start: Option<String>,
        #[arg(long)]
        end: Option<String>,
        #[arg(long)]
        include_internal: bool,
        #[arg(long)]
        limit: Option<i64>,
        #[arg(long)]
        offset: Option<i64>,
    },
}

#[derive(Args)]
pub struct ReportArgs {
    #[arg(long)]
    organization_id: Uuid,
    #[arg(long)]
    start: Option<String>,
    #[arg(long)]
    end: Option<String>,
    #[arg(long)]
    timezone: Option<String>,
    #[arg(long)]
    product: Option<String>,
    #[arg(long)]
    include_internal: bool,
    /// Write the report as CSV, overriding the output format
    #[arg(long)]
    csv: bool,
}

#[derive(Args)]
pub struct ReleaseReportArgs {
    #[command(flatten)]
    report: ReportArgs,
    #[arg(long)]
    release: Option<i64>,
    #[arg(long)]
    by_release: bool,
}

pub async fn run(action: AdminAction, ctx: &CommandContext) -> Result<()> {
    let AdminAction::Analytics { action } = action;
    let mut query = Vec::new();
    let mut csv = false;
    let route = match action {
        AdminAnalyticsAction::Products {
            organization_id,
            include_internal,
        } => {
            add_internal(&mut query, include_internal);
            format!("/admin/organizations/{organization_id}/analytics/products")
        }
        AdminAnalyticsAction::Statement(args) => {
            add_release(&mut query, args.release, args.by_release);
            csv = args.report.csv;
            report_route(&args.report, "statement", &mut query)
        }
        AdminAnalyticsAction::Customers(args) => {
            add_release(&mut query, args.release, args.by_release);
            csv = args.report.csv;
            report_route(&args.report, "customers", &mut query)
        }
        AdminAnalyticsAction::Visits { report, source } => {
            if let Some(source) = source {
                query.push(("source", source.to_string()));
            }
            csv = report.csv;
            report_route(&report, "visits", &mut query)
        }
        AdminAnalyticsAction::Sellers {
            start,
            end,
            include_internal,
            limit,
            offset,
        } => {
            query.extend(start.map(|v| ("start", v)));
            query.extend(end.map(|v| ("end", v)));
            query.extend(limit.map(|v| ("limit", v.to_string())));
            query.extend(offset.map(|v| ("offset", v.to_string())));
            add_internal(&mut query, include_internal);
            "/admin/growth/sellers".into()
        }
    };
    let response = ctx
        .http_client()
        .await?
        .get(format!("{}{route}", ctx.api_base()))
        .query(&query)
        .header(
            reqwest::header::ACCEPT,
            if csv { "text/csv" } else { "application/json" },
        )
        .send()
        .await
        .map_err(|e| anyhow::anyhow!("Failed to get admin analytics: {e}"))?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await.unwrap_or_default();
        anyhow::bail!("Failed to get admin analytics: {status} - {body}");
    }
    if csv {
        let mut stream = response.bytes_stream();
        let mut stdout = std::io::stdout();
        while let Some(chunk) = stream.try_next().await? {
            stdout.write_all(&chunk)?;
        }
        stdout.flush()?;
        Ok(())
    } else {
        let value: serde_json::Value = response.json().await?;
        super::managed::print_response(&value, ctx)
    }
}

fn add_internal(query: &mut Vec<(&'static str, String)>, include_internal: bool) {
    if include_internal {
        query.push(("include_internal", "true".into()));
    }
}

fn add_release(query: &mut Vec<(&'static str, String)>, release: Option<i64>, by_release: bool) {
    query.extend(release.map(|v| ("release", v.to_string())));
    if by_release {
        query.push(("by_release", "true".into()));
    }
}

fn report_route(
    report: &ReportArgs,
    kind: &'static str,
    query: &mut Vec<(&'static str, String)>,
) -> String {
    query.extend(report.start.clone().map(|v| ("start", v)));
    query.extend(report.end.clone().map(|v| ("end", v)));
    query.extend(report.timezone.clone().map(|v| ("timezone", v)));
    query.extend(report.product.clone().map(|v| ("product", v)));
    add_internal(query, report.include_internal);
    let action = if report.csv {
        query.push(("report", kind.into()));
        "export"
    } else {
        kind
    };
    format!(
        "/admin/organizations/{}/analytics/{action}",
        report.organization_id
    )
}
