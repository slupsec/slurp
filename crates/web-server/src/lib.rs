/// Web server providing REST API and WebSocket for the curl-cozy frontend.
pub mod api;
pub mod access;
pub mod certificate;
pub mod intruder;
pub mod scan;
mod scan_browser;
mod browser_launch;
pub mod browser_control;
pub mod ai_settings;
pub mod ai_chats;
mod scan_protocol;
mod scan_dependencies;
pub(crate) mod oast;
pub mod auto_audit;
mod forbidden_audit;
mod crlf_audit;
mod host_audit;
mod php2shell;
mod http2shell;
mod react2shell;
mod oauth_audit;
mod hapi_content;
mod nuxt_dot_segments;
mod daptin_language;
mod echo_static_bypass;
mod rembg_sam;
mod nginx_ui_secret;
mod js_audit;
mod secret_rules;
pub mod security;
pub mod proxy_settings;
pub mod flows;
pub mod workspace_archive;
pub mod ingest;
pub mod trust_settings;
pub mod reverse_settings;
pub mod capture_client;
pub mod origin;
pub mod race_sender;
pub mod agents;
pub mod reports;
mod nuclei;
mod nuclei_dsl;
pub mod scan_templates;
mod auto_templates;
pub mod replay;
pub mod http_sender;
mod http_target;
pub mod ui;
pub mod ws;
pub mod websocket;
pub mod websocket_replay;

use anyhow::Result;
use axum::routing::{get, post, put};
use axum::{Extension, Router};
use proxy_core::{Intercept, TrafficStorage};
use std::net::SocketAddr;
use std::sync::Arc;
use tower_http::cors::{Any, CorsLayer};
use tracing::info;

/// Start the web server on the given address.
///
/// This serves:
/// - REST API at `/api/traffic`, `/api/stats`, `/api/workspaces`, `/api/session`, `/api/intercept`
/// - WebSocket at `/api/ws`
///
/// Browsers may only reach it from pages served on this machine (see `origin`).
pub async fn start(addr: SocketAddr, storage: Arc<TrafficStorage>, intercept: Arc<Intercept>, proxy_control: proxy_core::ProxyControl, certificate: certificate::PublicCaCertificate) -> Result<()> {
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let home=std::env::var_os(if cfg!(windows){"USERPROFILE"}else{"HOME"}).ok_or_else(||anyhow::anyhow!("Home directory not set"))?;
    let access=access::ApiAccess::load(&std::path::PathBuf::from(home).join(".slurp"))?;
    serve(listener, storage, intercept, proxy_control, certificate, access).await
}

/// Serve an already-bound listener so the CLI can fail before reporting readiness.
pub async fn serve(listener: tokio::net::TcpListener, storage: Arc<TrafficStorage>, intercept: Arc<Intercept>, proxy_control: proxy_core::ProxyControl, certificate: certificate::PublicCaCertificate, access: access::ApiAccess) -> Result<()> {
    let (audit, _audit_runtime) = auto_audit::start(storage.clone(), intercept.clone());
    let (oast, _oast_runtime) = oast::start().await;
    let templates = scan_templates::TemplateStore::load_default();
    let _template_runtime = auto_templates::start(storage.clone(), intercept.clone(), audit.clone(), templates.clone(), oast.clone());
    let origins = origin::AllowedOrigins::from_env(listener.local_addr()?);
    let cors = CorsLayer::new()
        .allow_origin(origins.cors_predicate())
        .allow_methods(Any)
        .allow_headers(Any);

    let app = Router::new()
        .route("/api/scan/browser", post(scan_browser::render))
        .route("/api/scan/protocol", post(scan_protocol::probe))
        .route("/api/scan/host-header", post(host_audit::probe))
        .route("/api/scan/dependencies", post(scan_dependencies::lookup))
        .route("/api/scan/oast", get(oast::status))
        .route("/api/scan/oast/probes", post(oast::issue))
        .route("/api/scan/oast/keys", post(oast::issue_key))
        .route("/api/scan/oast/probes/:id", get(oast::poll))
        .route("/api/scan/automatic", get(auto_audit::status).put(auto_audit::settings))
        .route("/api/scan-templates", get(scan_templates::list).post(scan_templates::create))
        .route("/api/scan-templates/validate", post(scan_templates::validate))
        .route("/api/scan-templates/execute", post(scan_templates::execute))
        .route("/api/scan-templates/:name", get(scan_templates::get).put(scan_templates::update).delete(scan_templates::delete))
        .route("/api/workspaces/:id/scan-templates/run", get(scan_templates::job).post(scan_templates::start).delete(scan_templates::stop))
        .route("/api/ca.crt", get(certificate::download))
        .route("/api/browser", get(browser_control::status))
        .route("/api/browser/open", post(browser_control::open))
        .route("/api/browser/navigate", post(browser_control::navigate))
        .route("/api/browser/page", get(browser_control::read))
        .route("/api/browser/click", post(browser_control::click))
        .route("/api/browser/type", post(browser_control::type_text))
        .route("/api/browser/screenshot", get(browser_control::screenshot))
        .route("/api/browser/close", post(browser_control::close))
        .route("/api/websockets", get(websocket::connections))
        .route("/api/websockets/:id/frames", get(websocket::frames))
        .route("/api/replay/websocket", get(websocket_replay::handler))
        .route("/api/replay/send", post(http_sender::send))
        .route("/api/replay/send-group", post(race_sender::send_group))
        .route("/api/settings/proxy/interfaces", get(proxy_settings::interfaces))
        .route("/api/settings/proxy", get(proxy_settings::get).put(proxy_settings::update))
        // REST endpoints
        .route("/api/traffic", get(api::list_traffic).delete(api::clear_traffic).post(api::save_traffic))
        .route("/api/history", get(api::history_page))
        .route("/api/traffic/export", get(api::export_traffic))
        .route("/api/traffic/:id", get(api::get_traffic).delete(api::delete_traffic))
        .route("/api/traffic/:id/annotation", axum::routing::patch(api::annotate_traffic))
        .route("/api/stats", get(api::get_stats))
        .route("/api/info", get(api::get_info))
        .route("/api/workspaces/:id/profiles", get(security::get_profiles).put(security::put_profiles))
        .route("/api/workspaces/:id/matrix-runs", get(security::list_matrix))
        .route("/api/workspaces/:id/matrix-runs/:run", get(security::get_matrix).put(security::save_matrix))
        .route("/api/workspaces/:id/intruder", get(intruder::get_document).put(intruder::put_document))
        .route("/api/workspaces/:id/intruder-sources", get(intruder::list_sources).post(intruder::create_source))
        .route("/api/workspaces/:id/intruder-sources/:source", get(intruder::payload_page).delete(intruder::delete_source))
        .route("/api/workspaces/:id/intruder-sources/:source/append", post(intruder::append_source))
        .route("/api/workspaces/:id/intruder-sources/:source/finalize", post(intruder::finalize_source))
        .route("/api/workspaces/:id/intruder-runs", get(intruder::list_runs))
        .route("/api/workspaces/:id/intruder-runs/:run", get(intruder::get_run).put(intruder::put_run).delete(intruder::delete_run))
        .route("/api/workspaces/:id/intruder-runs/:run/results", get(intruder::list_results))
        .route("/api/workspaces/:id/intruder-runs/:run/results/:index", get(intruder::get_result).put(intruder::put_result))
        .route("/api/workspaces/:id/scan-findings",get(scan::list_findings))
        .route("/api/workspaces/:id/js-endpoints",get(scan::list_js_endpoints))
        .route("/api/workspaces/:id/scan-runs",get(scan::list_runs))
        .route("/api/workspaces/:id/scan-runs/:run",get(scan::get_run).put(scan::put_run).delete(scan::delete_run))
        // Workspaces
        .route("/api/workspaces", get(api::list_workspaces).post(api::create_workspace))
        .route(
            "/api/workspaces/:id",
            axum::routing::patch(api::rename_workspace).delete(api::delete_workspace),
        )
        .route("/api/workspaces/:id/activate", post(api::activate_workspace))
        .route("/api/ai/chat", post(ai_settings::chat_endpoint))
        .route("/api/settings/ai-agents", post(ai_settings::create_agent))
        .route("/api/settings/ai-agents/:agent", put(ai_settings::update_agent).delete(ai_settings::delete_agent))
        .route("/api/workspaces/:id/reports", get(reports::get_document).put(reports::put_program))
        .route("/api/workspaces/:id/reports/export", get(reports::export))
        .route("/api/workspaces/:id/reports/items", post(reports::add_items))
        .route("/api/workspaces/:id/reports/items/:item", axum::routing::put(reports::update_item).delete(reports::delete_item))
        .route("/api/workspaces/:id/reports/items/:item/render", get(reports::render_item))
        .route("/api/workspaces/:id/agents", get(agents::get_state).put(agents::put_document))
        .route("/api/workspaces/:id/agents/run", post(agents::run))
        .route("/api/workspaces/:id/agents/cancel", post(agents::cancel))
        .route("/api/workspaces/:id/agents/approve", post(agents::approve))
        .route("/api/ai/chats", get(ai_chats::list))
        .route("/api/ai/chats/:id", get(ai_chats::get).put(ai_chats::put).delete(ai_chats::delete))
        .route("/api/settings/ai", get(ai_settings::get))
        .route("/api/settings/ai/:provider", put(ai_settings::update))
        .route("/api/settings/ai/:provider/models", post(ai_settings::models))
        .route("/api/settings/ai/:provider/test", post(ai_settings::test))
        .route("/api/settings/upstream-trust", get(trust_settings::get).put(trust_settings::set_system))
        .route("/api/settings/upstream-trust/cas", post(trust_settings::add))
        .route("/api/settings/upstream-trust/cas/:name", axum::routing::delete(trust_settings::remove))
        .route("/api/settings/reverse-proxies", get(reverse_settings::list).post(reverse_settings::add))
        .route("/api/settings/reverse-proxies/:id", axum::routing::patch(reverse_settings::set_enabled).delete(reverse_settings::remove))
        .route("/api/ingest/hello", get(ingest::hello))
        .route("/api/ingest/batch", post(ingest::batch).layer(axum::extract::DefaultBodyLimit::max(96 * 1024 * 1024)))
        .route("/api/capture-clients", get(ingest::list_clients).post(ingest::create_client))
        .route("/api/capture-clients/:id", axum::routing::delete(ingest::delete_client))
        .route("/api/workspaces/:id/export", get(workspace_archive::export))
        .route("/api/workspaces/import", post(workspace_archive::import).layer(axum::extract::DefaultBodyLimit::disable()))
        .route("/api/workspaces/:id/replay", get(api::get_replay_tabs).put(api::put_replay_tabs))
        .route("/api/workspaces/:id/replay/tabs", post(replay::create))
        .route("/api/workspaces/:id/replay/tabs/:tab", axum::routing::patch(replay::edit))
        .route("/api/workspaces/:id/replay/tabs/:tab/send", post(replay::send))
        .route("/api/workspaces/:id/replay/tabs/:tab/runs", get(replay::list_runs).post(replay::save_run))
        .route("/api/workspaces/:id/replay/tabs/:tab/runs/:run", get(replay::get_run))
        .route("/api/workspaces/:id/flows", get(flows::get_document).put(flows::put_document))
        .route("/api/workspaces/:id/flow-runs", get(flows::list_runs))
        .route("/api/workspaces/:id/flow-runs/:run", get(flows::get_run).put(flows::put_run))
        // Session: has a workspace been chosen since the tool started?
        .route("/api/session", get(api::get_session))
        .route("/api/session/temporary", post(api::use_temporary_session))
        // Intercept
        .route("/api/intercept", get(api::get_intercept))
        .route("/api/intercept/settings", put(api::update_intercept_settings))
        .route("/api/intercept/scope", put(api::update_scope))
        .route("/api/intercept/forward-all", post(api::forward_all_held))
        .route("/api/intercept/:id/forward", post(api::forward_held))
        .route("/api/intercept/:id/drop", post(api::drop_held))
        // WebSocket
        .route("/api/ws", get(ws::ws_handler))
        .fallback(ui::serve)
        .layer(axum::middleware::from_fn_with_state(access, access::guard))
        // Replay saves carry whole response bodies (up to 2 MB, more once JSON-escaped)
        .layer(axum::extract::DefaultBodyLimit::max(32 * 1024 * 1024))
        // CORS (headers for allowed origins), then the guard that rejects the rest
        .layer(cors)
        .layer(axum::middleware::from_fn_with_state(origins, origin::guard))
        // Shared state
        .layer(Extension(intercept))
        .layer(Extension(proxy_control))
        .layer(Extension(certificate))
        .layer(Extension(audit))
        .layer(Extension(oast))
        .layer(Extension(browser_control::BrowserControl::default()))
        .layer(Extension(ai_settings::AiStore::load_default()))
        .layer(Extension(ai_chats::ChatStore::load_default()))
        .layer(Extension(agents::AgentJobs::default()))
        .layer(Extension(templates))
        .layer(Extension(scan_templates::TemplateJobs::default()))
        .with_state(storage);

    info!("🌐 Web server listening on http://{}", listener.local_addr()?);

    axum::serve(listener, app).await?;

    Ok(())
}
