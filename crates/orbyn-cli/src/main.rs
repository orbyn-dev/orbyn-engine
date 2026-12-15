//! `orbyn`: one binary for every server role, chosen by subcommand, so one Docker
//! image runs them all.

mod invite;
mod operator;

use clap::{Parser, Subcommand};
use orbyn_core::{Config, Database};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;

#[derive(Parser)]
#[command(name = "orbyn", version, about = "orbyn-engine")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Read private diagnostics using piped operator credentials.
    Operator(operator::Query),
    /// Serve the HTTP API.
    Serve,
    /// Run background jobs.
    Worker,
    /// Apply database migrations and exit.
    Migrate,
    /// Print a new value for ORBYN_AUTH_SETUP, the sign-in secret. Generate it
    /// once per deployment and keep it in the secret store: every replica needs
    /// the same value. Use the rotation guide to migrate an existing installation.
    AuthSetup,
    /// Export the stable support key for rotation from a legacy ORBYN_AUTH_SETUP.
    AuthSupportKey,
    /// The key service (Standard protection).
    #[command(subcommand)]
    Keyservice(Keyservice),
    /// Manages invite codes for the beta.
    #[command(disable_help_flag = true)]
    Invite {
        /// `create`, `list` or `revoke`, and their options.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
    },
    /// Exit 0 if the API at ADDRESS answers /health, for container health checks.
    Health {
        #[arg(default_value = "127.0.0.1:8080")]
        address: String,
    },
}

#[derive(Subcommand)]
enum Keyservice {
    /// Make the key-encryption key and the first signing identity in the HSM that
    /// ORBYN_HSM_MODULE, ORBYN_HSM_SLOT and ORBYN_HSM_PIN name, and print the identity's
    /// public key for client configuration to pin. Refuses, changing nothing, when the keys
    /// already exist.
    Init,
}

/// `orbyn keyservice init`.
fn keyservice_init() -> ExitCode {
    use base64::Engine as _;
    match orbyn_keyservice::pkcs11::init_from_env() {
        Ok(public) => {
            println!(
                "identity_version={}",
                orbyn_keyservice::FIRST_IDENTITY_VERSION
            );
            println!(
                "identity_public_key={}",
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(public)
            );
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("orbyn keyservice init: {message}");
            ExitCode::from(2)
        }
    }
}

fn init_tracing() {
    let filter = tracing_subscriber::EnvFilter::try_from_env("ORBYN_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let json = std::env::var("ORBYN_LOG_FORMAT").is_ok_and(|v| v == "json");
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    if json {
        builder.json().init();
    } else {
        builder.init();
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    if let Command::Health { address } = &cli.command {
        return health(address).await;
    }
    if let Command::AuthSupportKey = &cli.command {
        let Some(key) = std::env::var("ORBYN_AUTH_SETUP")
            .ok()
            .and_then(|v| orbyn_core::accounts::AuthSecrets::support_key(&v).ok())
        else {
            eprintln!("A legacy ORBYN_AUTH_SETUP is required.");
            return ExitCode::FAILURE;
        };
        println!("{}", key.as_str());
        return ExitCode::SUCCESS;
    }
    if let Command::AuthSetup = &cli.command {
        println!("{}", orbyn_core::accounts::AuthSecrets::generate().as_str());
        return ExitCode::SUCCESS;
    }
    if let Command::Keyservice(Keyservice::Init) = &cli.command {
        return keyservice_init();
    }
    if let Command::Invite { args } = &cli.command {
        // Read the arguments before the configuration: help and a mistake in them need no database.
        return invite_command(args, || async {
            let config = Config::from_env().map_err(|err| err.to_string())?;
            Database::connect_with_pool(&config.database_url, 2)
                .await
                // Never the error itself: it can hold the address and the password.
                .map_err(|_| invite::database_unreachable(invite::DATABASE_URL_SETTING))
        })
        .await;
    }
    if let Command::Operator(query) = &cli.command {
        return query.run().await;
    }
    init_tracing();
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) if err.is_operator_message() => {
            // Written for the operator: printed as it is, to stderr, with exit status 1.
            eprintln!("{err}");
            return ExitCode::FAILURE;
        }
        Err(err) => {
            tracing::error!(error = %err, "configuration");
            return ExitCode::from(2);
        }
    };
    let result = match cli.command {
        Command::Serve => serve(config).await,
        Command::Worker => worker(config).await,
        Command::Migrate => migrate(config).await,
        Command::Invite { .. }
        | Command::Operator(_)
        | Command::Health { .. }
        | Command::AuthSetup
        | Command::AuthSupportKey
        | Command::Keyservice(_) => Ok(()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            // A start-up error written for the operator is printed as it is, to stderr.
            if message.starts_with(orbyn_worker::OPERATOR_ERROR) {
                eprintln!("{message}");
            } else {
                tracing::error!(error = %message, "stopped");
            }
            ExitCode::FAILURE
        }
    }
}

/// `orbyn invite ...`: stdout and exit status 0, or stderr and exit status 1.
async fn invite_command<F, Fut>(args: &[String], connect: F) -> ExitCode
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Database, String>>,
{
    match invite_outcome(args, connect).await {
        Ok(text) => {
            print!("{}", with_newline(text));
            ExitCode::SUCCESS
        }
        Err(text) => {
            eprint!("{}", with_newline(text));
            ExitCode::FAILURE
        }
    }
}

/// What `orbyn invite <args>` says. The arguments are read first, so help and a mistake in them
/// never ask for the configuration or the database: `connect` runs only for a command that needs it.
async fn invite_outcome<F, Fut>(args: &[String], connect: F) -> invite::Outcome
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = Result<Database, String>>,
{
    match invite::parse(args)? {
        invite::Command::Help(text) => Ok(text),
        command => {
            let db = connect().await?;
            invite::execute(db.pool(), command).await
        }
    }
}

/// The text with exactly one newline at its end.
fn with_newline(mut text: String) -> String {
    if !text.ends_with('\n') {
        text.push('\n');
    }
    text
}

async fn serve(config: Config) -> Result<(), String> {
    if config.mail_log_codes {
        warn_log_codes();
    }
    let db = Database::connect_lazy_with_pool(&config.database_url, config.database_pool_size)
        .map_err(|e| e.to_string())?;
    let mut state = orbyn_server::AppState::new(Arc::new(db.clone()));
    if let Some(client) = config.compute_web {
        state = state.with_compute_web(client);
    }
    match &config.auth_setup {
        Some(setup) => {
            let secrets = orbyn_core::accounts::AuthSecrets::from_encoded(setup)
                .map_err(|e| e.to_string())?;
            let mut accounts =
                orbyn_core::Accounts::new(db.pool().clone(), secrets).with_signup(config.signup);
            if let Some(url) = &config.account_url {
                accounts = accounts.with_account_url(url);
            }
            if let Some(environment) = config.support_environment {
                accounts = accounts.with_support_references(environment);
            }
            state = state.with_accounts(accounts);
            let hub = orbyn_store::Hub::start(db.pool().clone());
            let mut store = orbyn_store::Store::new(db.pool().clone(), hub);
            let pool_size = db.pool().options().get_max_connections() as usize;
            let mut limits = *store.limits();
            if let Some(cap) = config.max_uploads_in_flight {
                // Uploads hold a connection for their whole run: leave one for the
                // live listener and two for reads and sign-in, or the cap stops
                // protecting the pool.
                let most = pool_size.saturating_sub(3).max(1);
                if cap > most {
                    tracing::warn!(
                        cap,
                        pool_size,
                        used = most,
                        "ORBYN_MAX_UPLOADS_IN_FLIGHT is above the pool size less three (the live listener and two spare); using the lower value"
                    );
                }
                limits.max_uploads_in_flight_global = cap.min(most);
            }
            if let Some(cap) = config.max_uploads_per_address {
                limits.max_uploads_in_flight_per_address = cap;
            }
            store = store.with_limits(limits);
            state = state.with_store(store);
            state = state.with_feeds(
                orbyn_core::feeds::Feeds::new(db.pool().clone()).map_err(|e| e.to_string())?,
            );
        }
        None => {
            tracing::warn!("ORBYN_AUTH_SETUP is not set: sign-up, sign-in and records answer 503")
        }
    }
    if let Some(client) = key_service_client(&config)? {
        state = state.with_key_service(Arc::new(client));
    }
    if let Some(name) = &config.client_ip_header {
        let header = name
            .parse()
            .map_err(|_| "ORBYN_CLIENT_IP_HEADER is not a header name".to_owned())?;
        state = state.with_client_ip_header(header);
    }
    let listener = tokio::net::TcpListener::bind(config.bind)
        .await
        .map_err(|e| e.to_string())?;
    let operators = operator::configured(&db)?;
    if operators.is_some() && config.internal_token.is_none() {
        return Err("Operator diagnostics require a separate ORBYN_INTERNAL_TOKEN".into());
    }
    let Some(internal_addr) = config.internal_bind else {
        if operators.is_some() {
            return Err("Operator diagnostics require ORBYN_INTERNAL_ADDR".into());
        }
        let app = orbyn_server::router(state, &config.allowed_origins)
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        tracing::info!(address = %config.bind, "serving");
        return axum::serve(listener, app)
            .with_graceful_shutdown(shutdown_signal())
            .await
            .map_err(|e| e.to_string());
    };
    let internal_listener = tokio::net::TcpListener::bind(internal_addr)
        .await
        .map_err(|e| e.to_string())?;
    let app = orbyn_server::router(state.clone(), &config.allowed_origins)
        .into_make_service_with_connect_info::<std::net::SocketAddr>();
    let mut internal_routes = orbyn_server::internal_router(state, config.internal_token.clone());
    if let Some(ops) = operators {
        internal_routes = internal_routes.merge(orbyn_server::operator_router(ops));
    }
    let internal_app =
        internal_routes.into_make_service_with_connect_info::<std::net::SocketAddr>();
    tracing::info!(address = %config.bind, "serving");
    tracing::info!(address = %internal_addr, "serving internal");
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let mut public_rx = shutdown_rx.clone();
    let mut internal_rx = shutdown_rx;
    let public_server = std::future::IntoFuture::into_future(
        axum::serve(listener, app).with_graceful_shutdown(async move {
            let _ = public_rx.wait_for(|done| *done).await;
        }),
    );
    let internal_server = std::future::IntoFuture::into_future(
        axum::serve(internal_listener, internal_app).with_graceful_shutdown(async move {
            let _ = internal_rx.wait_for(|done| *done).await;
        }),
    );
    tokio::pin!(public_server);
    tokio::pin!(internal_server);
    tokio::select! {
        () = shutdown_signal() => {
            let _ = shutdown_tx.send(true);
            let (public_res, internal_res) = tokio::join!(public_server, internal_server);
            public_res.map_err(|e| e.to_string())?;
            internal_res.map_err(|e| e.to_string())
        }
        public_res = &mut public_server => {
            let _ = shutdown_tx.send(true);
            let internal_res = internal_server.await;
            public_res.map_err(|e| e.to_string())?;
            internal_res.map_err(|e| e.to_string())?;
            Err("the public server stopped before a shutdown signal".to_owned())
        }
        internal_res = &mut internal_server => {
            let _ = shutdown_tx.send(true);
            let public_res = public_server.await;
            internal_res.map_err(|e| e.to_string())?;
            public_res.map_err(|e| e.to_string())?;
            Err("the internal server stopped before a shutdown signal".to_owned())
        }
    }
}

/// The loud start-up warning of `ORBYN_MAIL=log-codes`, written by the server and the worker alike.
fn warn_log_codes() {
    tracing::warn!("{}", orbyn_core::mail::LOG_CODES_WARNING);
}

/// How the worker sends email: over SMTP, which must be configured, unless `ORBYN_MAIL=log` asks
/// for development mode, which logs that a message was not sent and sends nothing. SMTP needs
/// `ORBYN_AUTH_SETUP` to open a queued message; in log mode, without it every message is logged as
/// not sent. A worker with neither refuses to start: it would accept sign-ups nobody can complete.
/// The key service's client, from the settings, when there are any: read the CA and the client
/// identity files and build it. TODO-design: the messages here are plain text.
fn key_service_client(config: &Config) -> Result<Option<orbyn_keyservice_client::Client>, String> {
    let Some(settings) = &config.key_service else {
        return Ok(None);
    };
    let read = |name: &str, path: &str| {
        std::fs::read(path).map_err(|_| format!("error: {name} can't be read\n  Check the path, and that the user running Orbyn can read the file."))
    };
    let ca = read("ORBYN_KEYSERVICE_CA_FILE", &settings.ca_file)?;
    let identity = read("ORBYN_KEYSERVICE_CLIENT_FILE", &settings.client_file)?;
    orbyn_keyservice_client::Client::new(&orbyn_keyservice_client::ClientConfig {
        base_url: &settings.url,
        server_ca_pem: &ca,
        identity_pem: &identity,
        timeout: Duration::from_secs(20),
    })
    .map(Some)
    .map_err(|_| "error: the key service settings are not usable\n  Check ORBYN_KEYSERVICE_URL and the two files.".to_owned())
}

fn mailer(config: &Config) -> Result<orbyn_worker::Mailer, String> {
    let key_service: Option<std::sync::Arc<dyn orbyn_worker::ServiceKeyRetirer>> =
        key_service_client(config)?.map(|c| std::sync::Arc::new(c) as _);
    let secrets = match &config.auth_setup {
        Some(setup) => Some(std::sync::Arc::new(
            orbyn_core::accounts::AuthSecrets::from_encoded(setup).map_err(|e| e.to_string())?,
        )),
        None => None,
    };
    // The configuration rejects simultaneous logging and SMTP settings.
    if config.mail_log_codes {
        warn_log_codes();
        return Ok(orbyn_worker::Mailer {
            secrets,
            account_url: config.account_url.clone(),
            push: std::sync::Arc::new(orbyn_core::push::NoPush),
            sender: std::sync::Arc::new(orbyn_core::mail::LogCodes),
            key_service: key_service.clone(),
        });
    }
    match (&config.smtp_url, &config.mail_from) {
        (Some(url), Some(from)) => {
            if secrets.is_none() {
                return Err(format!(
                    "{}the worker has ORBYN_SMTP_URL but no ORBYN_AUTH_SETUP\n  The worker needs ORBYN_AUTH_SETUP to open queued messages. Set it to\n  the same value the server uses.",
                    orbyn_worker::OPERATOR_ERROR
                ));
            }
            let sender = orbyn_worker::Smtp::new(url, from, config.smtp_ca_file.as_deref())?
                .with_site(config.environment.clone(), config.account_url.clone());
            // Warnings written for the operator go to stderr as they are; the worker goes on.
            for warning in sender.ca_warnings() {
                eprintln!("{warning}");
            }
            Ok(orbyn_worker::Mailer {
                secrets,
                account_url: config.account_url.clone(),
                push: std::sync::Arc::new(orbyn_core::push::NoPush),
                sender: std::sync::Arc::new(sender),
                key_service: key_service.clone(),
            })
        }
        _ if !config.mail_log_only => Err(format!(
            "{}the worker has no ORBYN_SMTP_URL, so it can't send mail\n  Set ORBYN_SMTP_URL. For development only, set ORBYN_MAIL=log to skip\n  sending: the log notes each email that wasn't sent, without its\n  contents.",
            orbyn_worker::OPERATOR_ERROR
        )),
        _ => {
            tracing::warn!("ORBYN_MAIL=log: email is logged as not sent, and nothing is sent");
            Ok(orbyn_worker::Mailer {
                secrets,
                account_url: config.account_url.clone(),
                push: std::sync::Arc::new(orbyn_core::push::NoPush),
                sender: std::sync::Arc::new(orbyn_core::mail::LogOnly),
                key_service,
            })
        }
    }
}

async fn worker(config: Config) -> Result<(), String> {
    let db = Database::connect_with_pool(&config.database_url, config.database_pool_size)
        .await
        .map_err(|e| e.to_string())?;
    let (tx, rx) = watch::channel(false);
    let id = format!("worker-{}", uuid::Uuid::new_v4());
    let mailer = mailer(&config)?;
    let mut task = tokio::spawn(orbyn_worker::run(db, id, config.purge_after, mailer, rx));
    tokio::select! {
        () = shutdown_signal() => {
            let _ = tx.send(true);
            task.await.map_err(|e| e.to_string())
        }
        ended = &mut task => {
            let reason = match ended {
                Ok(()) => "the worker stopped before a shutdown signal".to_owned(),
                Err(err) => format!("the worker task failed: {err}"),
            };
            tracing::error!(reason = %reason, "worker ended unexpectedly");
            Err(reason)
        }
    }
}

async fn migrate(config: Config) -> Result<(), String> {
    let db = Database::connect(&config.database_url)
        .await
        .map_err(|e| e.to_string())?;
    db.migrate().await.map_err(|e| e.to_string())?;
    tracing::info!("migrations applied");
    Ok(())
}

/// A tiny HTTP/1.0 GET, so the distroless image needs no curl.
async fn health(address: &str) -> ExitCode {
    let attempt = async {
        let mut stream = tokio::net::TcpStream::connect(address).await.ok()?;
        stream
            .write_all(format!("GET /health HTTP/1.0\r\nHost: {address}\r\n\r\n").as_bytes())
            .await
            .ok()?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await.ok()?;
        let text = String::from_utf8_lossy(&response);
        Some(text.starts_with("HTTP/1.0 200") || text.starts_with("HTTP/1.1 200"))
    };
    match tokio::time::timeout(Duration::from_secs(3), attempt).await {
        Ok(Some(true)) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

/// Ctrl+C everywhere, and SIGTERM on Unix, which is how containers stop.
async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> Config {
        let mut all = vec![("DATABASE_URL", "postgres://x")];
        all.extend_from_slice(pairs);
        Config::from_lookup(|name| {
            all.iter()
                .find(|(k, _)| *k == name)
                .map(|(_, v)| (*v).to_owned())
        })
        .expect("config")
    }

    #[tokio::test]
    async fn the_worker_logs_unsent_mail_with_no_smtp_and_needs_the_setup_to_send_any() {
        // No SMTP: refused, unless development mode is asked for by name.
        let refused = mailer(&config(&[])).expect_err("refused");
        assert!(refused.contains("ORBYN_SMTP_URL") && refused.contains("ORBYN_MAIL=log"));
        assert!(mailer(&config(&[("ORBYN_MAIL", "log")])).is_ok());
        let setup = orbyn_core::accounts::AuthSecrets::generate();
        assert!(
            mailer(&config(&[
                ("ORBYN_AUTH_SETUP", setup.as_str()),
                ("ORBYN_MAIL", "log")
            ]))
            .is_ok()
        );
        // SMTP without the setup that opens queued messages is refused, naming the setting.
        let error = mailer(&config(&[
            ("ORBYN_SMTP_URL", "smtps://mail.example.com"),
            ("ORBYN_MAIL_FROM", "hello@example.com"),
        ]))
        .expect_err("refused");
        assert!(
            error.contains("ORBYN_AUTH_SETUP") && !error.contains("mail.example.com"),
            "{error}"
        );
        // SMTP with it, and a bad setting is named without echoing it.
        let ok = config(&[
            ("ORBYN_AUTH_SETUP", setup.as_str()),
            ("ORBYN_SMTP_URL", "smtps://mail.example.com"),
            ("ORBYN_MAIL_FROM", "hello@example.com"),
        ]);
        assert!(mailer(&ok).is_ok());
        let bad = config(&[
            ("ORBYN_AUTH_SETUP", setup.as_str()),
            ("ORBYN_SMTP_URL", "smtps://mail.example.com"),
            ("ORBYN_MAIL_FROM", "not an address"),
        ]);
        assert!(
            mailer(&bad)
                .expect_err("refused")
                .contains("ORBYN_MAIL_FROM")
        );
    }

    #[tokio::test]
    async fn direct_gmail_requires_starttls_and_keeps_credentials_private() {
        let setup = orbyn_core::accounts::AuthSecrets::generate();
        let settings = |url: &str| {
            config(&[
                ("ORBYN_ENV", "production"),
                ("ORBYN_AUTH_SETUP", setup.as_str()),
                ("ORBYN_MAIL", ""),
                ("ORBYN_SMTP_URL", url),
                ("ORBYN_MAIL_FROM", "Orbyn <reminders@example.com>"),
            ])
        };
        let url = "smtp://relay%40example.com:fake%3Ap%40ss%2F@smtp.gmail.com:587";
        let secure = settings(&format!("{url}?tls=required"));
        assert!(!secure.mail_log_only && !secure.mail_log_codes);
        assert!(mailer(&secure).is_ok());
        assert!(!format!("{secure:?}").contains("fake"));
        let error = mailer(&settings(url)).expect_err("STARTTLS must be required");
        assert!(error.contains("tls=required"));
        assert!(!error.contains("fake") && !error.contains("relay%40"));
    }

    #[tokio::test]
    async fn workspace_relay_builds_with_ip_or_encoded_auth_without_contacting_google() {
        let setup = orbyn_core::accounts::AuthSecrets::generate();
        for url in [
            "smtp://smtp-relay.gmail.com:587?tls=required",
            "smtp://relay%40example.com:fake%3Ap%40ss%2F@smtp-relay.gmail.com:587?tls=required",
        ] {
            let settings = config(&[
                ("ORBYN_ENV", "production"),
                ("ORBYN_AUTH_SETUP", setup.as_str()),
                ("ORBYN_MAIL", ""),
                ("ORBYN_SMTP_URL", url),
                ("ORBYN_MAIL_FROM", "Orbyn <hello@example.com>"),
            ]);
            assert!(!settings.mail_log_only && !settings.mail_log_codes);
            assert!(mailer(&settings).is_ok());
            assert!(!format!("{settings:?}").contains("fake"));
        }
    }

    #[tokio::test]
    async fn an_unreadable_smtp_ca_file_stops_the_worker_at_start() {
        let setup = orbyn_core::accounts::AuthSecrets::generate();
        let bad = config(&[
            ("ORBYN_AUTH_SETUP", setup.as_str()),
            ("ORBYN_SMTP_URL", "smtps://mail.example.com"),
            ("ORBYN_MAIL_FROM", "hello@example.com"),
            ("ORBYN_SMTP_CA_FILE", "/nonexistent/orbyn-ca.pem"),
        ]);
        let error = mailer(&bad).expect_err("refused");
        assert!(error.contains("ORBYN_SMTP_CA_FILE"), "{error}");
    }

    #[tokio::test]
    async fn the_worker_start_up_messages_are_as_designed() {
        // No SMTP at all.
        assert_eq!(
            mailer(&config(&[])).expect_err("refused"),
            "error: the worker has no ORBYN_SMTP_URL, so it can't send mail\n  Set ORBYN_SMTP_URL. For development only, set ORBYN_MAIL=log to skip\n  sending: the log notes each email that wasn't sent, without its\n  contents."
        );
        // SMTP without the setup that opens queued messages.
        let error = mailer(&config(&[
            ("ORBYN_SMTP_URL", "smtps://mail.example.com"),
            ("ORBYN_MAIL_FROM", "hello@example.com"),
        ]))
        .expect_err("refused");
        assert_eq!(
            error,
            "error: the worker has ORBYN_SMTP_URL but no ORBYN_AUTH_SETUP\n  The worker needs ORBYN_AUTH_SETUP to open queued messages. Set it to\n  the same value the server uses."
        );
        assert!(error.lines().skip(1).all(|l| l.len() <= 72));
    }

    // ---- ORBYN_MAIL=log-codes ----

    /// What a test captured. The log events of the thread that asked for it land here.
    #[derive(Clone, Default)]
    struct Logs(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    thread_local! {
        /// Where this thread's log events go, if a test is capturing them.
        static CAPTURING: std::cell::RefCell<Option<Logs>> = const { std::cell::RefCell::new(None) };
    }

    /// The writer of the one subscriber the tests share: it writes into the capture of the thread
    /// that logged, and drops the event on a thread that is not capturing.
    #[derive(Clone, Copy)]
    struct ToThisThreadsCapture;

    impl std::io::Write for ToThisThreadsCapture {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            CAPTURING.with(|slot| {
                if let Some(logs) = slot.borrow().as_ref() {
                    logs.0.lock().expect("lock").extend_from_slice(bytes);
                }
            });
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ToThisThreadsCapture {
        type Writer = ToThisThreadsCapture;
        fn make_writer(&'a self) -> Self::Writer {
            *self
        }
    }

    /// Stops this thread's capture when the test ends.
    struct Capturing;

    impl Drop for Capturing {
        fn drop(&mut self) {
            CAPTURING.with(|slot| *slot.borrow_mut() = None);
        }
    }

    /// Captures the log events of this test.
    ///
    /// **One subscriber for the whole test binary, set once as the global default**, with the
    /// capture chosen per thread. A scoped default (`set_default`) per test looks the same but is
    /// not: `tracing` decides once per call site whether anyone is listening, and a call site that
    /// another test reached on a thread with no subscriber is remembered as "nobody", so this
    /// test's event was dropped depending on which test got there first. With a global subscriber
    /// there is always a listener and nothing is cached as "never".
    fn capture() -> (Logs, Capturing) {
        static SUBSCRIBER: std::sync::Once = std::sync::Once::new();
        SUBSCRIBER.call_once(|| {
            let _ = tracing::subscriber::set_global_default(
                tracing_subscriber::fmt()
                    .with_writer(ToThisThreadsCapture)
                    .with_ansi(false)
                    .without_time()
                    .finish(),
            );
        });
        let logs = Logs::default();
        CAPTURING.with(|slot| *slot.borrow_mut() = Some(logs.clone()));
        (logs, Capturing)
    }

    /// The settings of a staging worker, with a real setup to open messages.
    fn staging(setup: &str) -> [(&str, &str); 3] {
        [
            ("ORBYN_MAIL", "log-codes"),
            ("ORBYN_ENV", "staging"),
            ("ORBYN_AUTH_SETUP", setup),
        ]
    }

    #[tokio::test]
    async fn the_worker_in_log_codes_mode_warns_at_start_and_writes_each_code_to_the_log() {
        let (logs, _guard) = capture();
        let setup = orbyn_core::accounts::AuthSecrets::generate();
        let mailer = mailer(&config(&staging(setup.as_str()))).expect("the worker starts");
        let started = String::from_utf8_lossy(&logs.0.lock().expect("lock")).into_owned();
        assert_eq!(started.matches("WARN").count(), 1, "{started}");
        assert!(started.contains("ORBYN_MAIL=log-codes: codes are written to this log with the address they belong to, and no email is sent. This is for staging only."), "{started}");
        let mail = orbyn_core::mail::Mail {
            kind: orbyn_core::mail::Kind::VerifyEmail,
            account: None,
            to: "sam@example.com".to_owned(),
            code: Some("K7QMR4TW".to_owned()),
        };
        mailer.sender.send(&mail).await.expect("sent");
        let all = String::from_utf8_lossy(&logs.0.lock().expect("lock")).into_owned();
        assert!(
            all.contains(
                "WARN orbyn_core::mail: staging only, not emailed: code K7QM-R4TW for sam@example.com"
            ),
            "{all}"
        );
    }

    #[tokio::test]
    async fn the_server_and_the_worker_both_refuse_log_codes_outside_staging() {
        // The check is in the configuration both read, so neither process gets as far as a mailer.
        for (name, pairs) in [
            ("no ORBYN_ENV", vec![("ORBYN_MAIL", "log-codes")]),
            (
                "open sign-up",
                vec![
                    ("ORBYN_MAIL", "log-codes"),
                    ("ORBYN_ENV", "staging"),
                    ("ORBYN_SIGNUP", "open"),
                ],
            ),
            (
                "production host",
                vec![
                    ("ORBYN_MAIL", "log-codes"),
                    ("ORBYN_ENV", "staging"),
                    ("ORBYN_AUTH_SETUP", "a-setup"),
                    ("ORBYN_ACCOUNT_URL", "https://account.orbyn.dev"),
                ],
            ),
            (
                "no ORBYN_AUTH_SETUP",
                vec![("ORBYN_MAIL", "log-codes"), ("ORBYN_ENV", "staging")],
            ),
        ] {
            let mut all = vec![("DATABASE_URL", "postgres://x")];
            all.extend(pairs);
            let error = Config::from_lookup(|n| {
                all.iter()
                    .find(|(k, _)| *k == n)
                    .map(|(_, v)| (*v).to_owned())
            })
            .expect_err(name);
            assert!(
                error.is_operator_message(),
                "{name}: printed to stderr as it is"
            );
        }
    }

    #[tokio::test]
    async fn plain_log_mode_warns_as_before_and_logs_no_code() {
        let (logs, _guard) = capture();
        let mailer = mailer(&config(&[("ORBYN_MAIL", "log")])).expect("log mode");
        let mail = orbyn_core::mail::Mail {
            kind: orbyn_core::mail::Kind::VerifyEmail,
            account: None,
            to: "sam@example.com".to_owned(),
            code: Some("482913".to_owned()),
        };
        mailer.sender.send(&mail).await.expect("sent");
        let all = String::from_utf8_lossy(&logs.0.lock().expect("lock")).into_owned();
        assert!(
            all.contains("ORBYN_MAIL=log: email is logged as not sent, and nothing is sent"),
            "{all}"
        );
        assert!(
            !all.contains("482913") && !all.contains("sam@example.com"),
            "{all}"
        );
    }

    fn words(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|p| (*p).to_owned()).collect()
    }

    /// A `connect` that counts how often it is asked, and then fails the way a missing setting does.
    fn counting(
        asked: &std::sync::atomic::AtomicUsize,
    ) -> impl FnOnce() -> std::future::Ready<Result<Database, String>> + '_ {
        move || {
            asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            std::future::ready(Err("DATABASE_URL is not set".to_owned()))
        }
    }

    #[tokio::test]
    async fn invite_help_and_mistakes_in_the_arguments_never_ask_for_the_configuration() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let asked = AtomicUsize::new(0);
        for parts in [
            &["--help"][..],
            &["help"],
            &["create", "--help"],
            &["list", "-h"],
            &[],
            &["frobnicate"],
            &["create", "--count", "0"],
            &["create", "--expires-days", "soon"],
            &["create", "--label", "a@b"],
            &["create", "--frob"],
            &["create", "--label"],
            &["create", "extra"],
            &["revoke"],
            &["revoke", "7f3a", "extra"],
        ] {
            let _ = invite_outcome(&words(parts), counting(&asked)).await;
            assert_eq!(asked.load(Ordering::SeqCst), 0, "{parts:?}");
        }
        // The same words that parse are the ones that do ask, once, and the failure is printed as it is.
        for parts in [&["list"][..], &["create"], &["revoke", "7f3a"]] {
            let before = asked.load(Ordering::SeqCst);
            let outcome = invite_outcome(&words(parts), counting(&asked)).await;
            assert_eq!(asked.load(Ordering::SeqCst), before + 1, "{parts:?}");
            assert_eq!(outcome, Err("DATABASE_URL is not set".to_owned()));
        }
    }

    #[tokio::test]
    async fn invite_help_is_the_help_text_with_no_database_setting_at_all() {
        let asked = std::sync::atomic::AtomicUsize::new(0);
        assert_eq!(
            invite_outcome(&words(&["--help"]), counting(&asked)).await,
            Ok(invite::HELP.to_owned())
        );
        assert_eq!(
            invite_outcome(&words(&["frobnicate"]), counting(&asked)).await,
            Err(invite::unknown_command("frobnicate"))
        );
    }
}
