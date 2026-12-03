use std::io::Write;

use anyhow::Result;
use clap::{Args, Subcommand};
use futures_util::TryStreamExt;
use uuid::Uuid;

use crate::{CommandContext, config::ContextConfig};

#[derive(Subcommand)]
pub enum AnalyticsAction {
    /// List the organization's products and default report time zone
    Products {
        #[arg(long)]
        organization_id: Option<Uuid>,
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
}

#[derive(Args)]
pub struct ReportArgs {
    #[arg(long)]
    organization_id: Option<Uuid>,
    #[arg(long)]
    start: Option<String>,
    #[arg(long)]
    end: Option<String>,
    #[arg(long)]
    timezone: Option<String>,
    #[arg(long)]
    product: Option<String>,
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

fn organization_id(explicit: Option<Uuid>) -> Result<Uuid> {
    if let Some(id) = explicit {
        return Ok(id);
    }
    let id = ContextConfig::load()?.org_id.ok_or_else(|| {
        anyhow::anyhow!("Pass --organization-id, or save one with seren set-context set --org-id.")
    })?;
    Ok(Uuid::parse_str(&id)?)
}

pub async fn run(action: AnalyticsAction, ctx: &CommandContext) -> Result<()> {
    match action {
        AnalyticsAction::Products {
            organization_id: id,
        } => {
            let id = organization_id(id)?;
            let response = ctx
                .client()
                .await?
                .list_seller_analytics_products(&id)
                .await?;
            super::managed::print_response(&response.into_inner(), ctx)
        }
        AnalyticsAction::Statement(args) => run_release_report(args, ctx, true).await,
        AnalyticsAction::Customers(args) => run_release_report(args, ctx, false).await,
        AnalyticsAction::Visits { report, source } => {
            let id = organization_id(report.organization_id)?;
            let client = ctx.client().await?;
            if report.csv {
                return export(
                    &client,
                    &id,
                    &report,
                    None,
                    None,
                    seren::ExportSellerAnalyticsReport::Visits,
                    source,
                )
                .await;
            }
            let response = client
                .get_seller_analytics_visits(
                    &id,
                    report.end.as_deref(),
                    report.product.as_deref(),
                    source,
                    report.start.as_deref(),
                    report.timezone.as_deref(),
                )
                .await?;
            super::managed::print_response(&response.into_inner(), ctx)
        }
    }
}

async fn run_release_report(
    args: ReleaseReportArgs,
    ctx: &CommandContext,
    statement: bool,
) -> Result<()> {
    let report = args.report;
    let id = organization_id(report.organization_id)?;
    let client = ctx.client().await?;
    let by_release = args.by_release.then_some(true);
    if report.csv {
        let kind = if statement {
            seren::ExportSellerAnalyticsReport::Statement
        } else {
            seren::ExportSellerAnalyticsReport::Customers
        };
        return export(&client, &id, &report, by_release, args.release, kind, None).await;
    }
    if statement {
        let response = client
            .get_seller_analytics_statement(
                &id,
                by_release,
                report.end.as_deref(),
                report.product.as_deref(),
                args.release,
                report.start.as_deref(),
                report.timezone.as_deref(),
            )
            .await?;
        super::managed::print_response(&response.into_inner(), ctx)
    } else {
        let response = client
            .get_seller_analytics_customers(
                &id,
                by_release,
                report.end.as_deref(),
                report.product.as_deref(),
                args.release,
                report.start.as_deref(),
                report.timezone.as_deref(),
            )
            .await?;
        super::managed::print_response(&response.into_inner(), ctx)
    }
}

async fn export(
    client: &seren::Client,
    id: &Uuid,
    report: &ReportArgs,
    by_release: Option<bool>,
    release: Option<i64>,
    kind: seren::ExportSellerAnalyticsReport,
    source: Option<seren::VisitSource>,
) -> Result<()> {
    let response = client
        .export_seller_analytics(
            id,
            by_release,
            report.end.as_deref(),
            report.product.as_deref(),
            release,
            kind,
            source,
            report.start.as_deref(),
            report.timezone.as_deref(),
        )
        .await?;
    let mut stream = response.into_inner_stream();
    let mut stdout = std::io::stdout();
    while let Some(chunk) = stream.try_next().await? {
        stdout.write_all(&chunk)?;
    }
    stdout.flush()?;
    Ok(())
}
