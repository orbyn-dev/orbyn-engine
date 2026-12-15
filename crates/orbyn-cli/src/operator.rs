//! Pipe the credential, then (for support) a reference, one per line.
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use orbyn_core::{
    Database,
    accounts::operator::{Operators, Proof, Report},
};
use std::{
    io::{IsTerminal, Read},
    process::ExitCode,
    time::Duration,
};

pub fn configured(db: &Database) -> Result<Option<Operators>, String> {
    let Some(value) = std::env::var_os("ORBYN_OPERATORS") else {
        return Ok(None);
    };
    if value.is_empty() {
        return Ok(None);
    }
    let environment = std::env::var("ORBYN_ENV").unwrap_or_default();
    Operators::new(db.clone(), &environment, value.to_str().unwrap_or(""))
        .map(Some)
        .ok_or_else(|| "Invalid ORBYN_OPERATORS or ORBYN_ENV".into())
}

#[derive(clap::Args)]
pub struct Query {
    /// Target must be the local Engine private listener.
    #[arg(long)]
    port: u16,
    #[arg(long,value_parser=["staging","production"])]
    environment: String,
    #[arg(value_parser=["health","approval_code","approval_link"])]
    purpose: String,
}
impl Query {
    pub async fn run(&self) -> ExitCode {
        match self.request().await {
            Ok(report) => {
                println!("Environment {}", self.environment);
                if let Ok(output) = serde_json::to_string_pretty(&report) {
                    println!("{output}");
                }
                println!(
                    "{}",
                    match report {
                        Report::Health { .. } =>
                            "Null means no evidence. Queue completion does not establish inbox delivery.",
                        Report::Support {
                            proof: Proof::Expired | Proof::Stale,
                            ..
                        } => "Request a new confirmation on the intended device.",
                        Report::Support {
                            proof: Proof::Consumed,
                            ..
                        } => "Refresh the current device before retrying.",
                        Report::Support {
                            proof: Proof::ReviewOnly,
                            ..
                        } =>
                            "Review Devices on a trusted browser. Opening a link does not approve a device.",
                        Report::Support { .. } =>
                            "Check the latest message. Relay acceptance does not establish delivery. Never ask for a code.",
                    }
                );
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("{message}");
                ExitCode::FAILURE
            }
        }
    }
    async fn request(&self) -> Result<Report, &'static str> {
        const INVALID: &str =
            "Pipe the operator token and, for support, a reference on separate lines.";
        const FAILED: &str = "Diagnostics unavailable. Check the private listener and audit store.";
        let mut input = String::new();
        if std::io::stdin().is_terminal()
            || std::io::stdin()
                .take(128)
                .read_to_string(&mut input)
                .is_err()
            || input.len() >= 128
        {
            return Err(INVALID);
        }
        let mut lines = input.lines();
        let token = lines.next().ok_or(INVALID)?;
        let reference = if self.purpose == "health" {
            ""
        } else {
            lines
                .next()
                .filter(|v| URL_SAFE_NO_PAD.decode(v).is_ok_and(|n| n.len() == 24))
                .ok_or(INVALID)?
        };
        if lines.next().is_some() || !URL_SAFE_NO_PAD.decode(token).is_ok_and(|n| n.len() == 32) {
            return Err(INVALID);
        }
        let mut response = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|_| FAILED)?
            .post(format!(
                "http://127.0.0.1:{}/internal/v1/operator/{}",
                self.port, self.purpose
            ))
            .bearer_auth(token)
            .header("x-orbyn-environment", &self.environment)
            .body(reference.to_owned())
            .send()
            .await
            .map_err(|_| FAILED)?;
        match response.status().as_u16() {
            200 => {}
            403 => return Err("Access denied."),
            404 => return Err("No current evidence for this request."),
            _ => return Err(FAILED),
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| FAILED)? {
            if body.len() + chunk.len() > 2048 {
                return Err(FAILED);
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body).map_err(|_| FAILED)
    }
}
