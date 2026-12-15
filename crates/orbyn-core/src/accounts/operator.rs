//! A separate read-only authority. Never accept an account session or a Hub token.
use super::support;
use crate::Database;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use uuid::Uuid;

struct Principal {
    name: String,
    scope: String,
    digest: Vec<u8>,
}
pub struct Operators {
    db: Database,
    environment: String,
    principals: Vec<Principal>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Report {
    Health {
        migrations_current: bool,
        queued: i64,
        running: i64,
        stale_leases: i64,
        failed: i64,
        oldest_queued_seconds: Option<i64>,
        worker_heartbeat: Option<()>,
        key_version_readiness: Option<()>,
    },
    Support {
        queue: Queue,
        handoff: Option<Handoff>,
        proof: Proof,
        requested_seconds_ago: i64,
        handoff_seconds_ago: Option<i64>,
        consumed_seconds_ago: Option<i64>,
    },
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Queue {
    Queued,
    Running,
    Done,
    Failed,
    Unknown,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Handoff {
    RelayAccepted,
    LogOnly,
}
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proof {
    Consumed,
    Expired,
    Stale,
    ReviewOnly,
    Active,
    Unknown,
}
#[derive(Debug, PartialEq)]
pub enum Error {
    Denied,
    Unknown,
    Unavailable,
    Invalid,
}

impl Operators {
    /// Provision one independent credential per operator and role. Malformed
    /// configuration disables startup instead of silently broadening access.
    pub fn new(db: Database, environment: &str, entries: &str) -> Option<Self> {
        if !matches!(environment, "production" | "staging") || entries.len() > 8192 {
            return None;
        }
        let mut principals = Vec::<Principal>::new();
        for entry in entries.split(',') {
            let mut fields = entry.split(':');
            let (env, name, scope, hash) = (
                fields.next()?,
                fields.next()?,
                fields.next()?,
                fields.next()?,
            );
            let digest = URL_SAFE_NO_PAD.decode(hash).ok()?;
            if env != environment
                || fields.next().is_some()
                || digest.len() != 32
                || !matches!(scope, "health.read" | "support.read")
                || name == "anonymous"
                || name.len() > 24
                || !name.as_bytes().first()?.is_ascii_lowercase()
                || !name.bytes().all(|b| {
                    b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'-')
                })
                || principals
                    .iter()
                    .any(|p| p.digest == digest || (p.name == name && p.scope == scope))
            {
                return None;
            }
            principals.push(Principal {
                name: name.into(),
                scope: scope.into(),
                digest,
            });
        }
        Some(Self {
            db,
            environment: environment.into(),
            principals,
        })
    }

    async fn audit(
        &self,
        id: Uuid,
        actor: &str,
        purpose: &str,
        outcome: &str,
    ) -> Result<(), Error> {
        sqlx::query("INSERT INTO operator_audit(correlation,environment,actor,purpose,outcome) VALUES($1,$2,$3,$4,$5)")
            .bind(id).bind(&self.environment).bind(actor).bind(purpose).bind(outcome)
            .execute(self.db.pool()).await.map_err(|_|Error::Unavailable)?;
        Ok(())
    }

    pub async fn read(
        &self,
        environment: &str,
        token: &str,
        purpose: &str,
        reference: &str,
    ) -> Result<Report, Error> {
        let digest = Sha256::new()
            .chain_update(b"orbyn/operator/v1:")
            .chain_update(self.environment.as_bytes())
            .chain_update(b":")
            .chain_update(token.as_bytes())
            .finalize();
        let principal = self
            .principals
            .iter()
            .find(|p| bool::from(p.digest.ct_eq(digest.as_slice())))
            .filter(|_| URL_SAFE_NO_PAD.decode(token).is_ok_and(|t| t.len() == 32));
        let actor = principal.map_or("anonymous", |p| p.name.as_str());
        let purpose = match purpose {
            "health" | "approval_code" | "approval_link" => purpose,
            _ => "invalid",
        };
        let id = Uuid::new_v4();
        self.audit(id, actor, purpose, "attempt").await?;
        let role = if purpose == "health" {
            "health.read"
        } else {
            "support.read"
        };
        let result = if environment != self.environment || principal.is_none_or(|p| p.scope != role)
        {
            Err(Error::Denied)
        } else if purpose == "invalid" || (purpose == "health" && !reference.is_empty()) {
            Err(Error::Invalid)
        } else if purpose == "health" {
            self.health().await.map_err(|_| Error::Unavailable)
        } else {
            self.support(purpose, reference).await
        };
        let outcome = match &result {
            Ok(_) => "found",
            Err(Error::Denied) => "denied",
            Err(Error::Invalid) => "invalid",
            Err(Error::Unknown) => "unknown",
            Err(Error::Unavailable) => "failed",
        };
        self.audit(id, actor, purpose, outcome).await?;
        result
    }

    async fn health(&self) -> Result<Report, sqlx::Error> {
        let (queued,running,stale_leases,failed,oldest_queued_seconds):(i64,i64,i64,i64,Option<i64>)=sqlx::query_as(
            "SELECT count(*) FILTER(WHERE state='queued'),count(*) FILTER(WHERE state='running' AND lease_until>statement_timestamp()),
             count(*) FILTER(WHERE state='running' AND (lease_until IS NULL OR lease_until<=statement_timestamp())),
             count(*) FILTER(WHERE state='failed'),floor(extract(epoch FROM statement_timestamp()-min(created_at) FILTER(WHERE state='queued')))::bigint
             FROM jobs WHERE kind='email'").fetch_one(self.db.pool()).await?;
        Ok(Report::Health {
            migrations_current: self.db.migrations_current().await?,
            queued,
            running,
            stale_leases,
            failed,
            oldest_queued_seconds,
            worker_heartbeat: None,
            key_version_readiness: None,
        })
    }

    async fn support(&self, purpose: &str, reference: &str) -> Result<Report, Error> {
        let e = support::lookup(self.db.pool(), &self.environment, purpose, reference)
            .await
            .map_err(|_| Error::Unavailable)?
            .ok_or(Error::Unknown)?;
        Ok(Report::Support {
            queue: match e.queue.as_str() {
                "queued" => Queue::Queued,
                "running" => Queue::Running,
                "done" => Queue::Done,
                "failed" => Queue::Failed,
                _ => Queue::Unknown,
            },
            handoff: match e.handoff.as_deref() {
                Some("relay_accepted") => Some(Handoff::RelayAccepted),
                Some("log_only") => Some(Handoff::LogOnly),
                _ => None,
            },
            proof: match e.proof.as_str() {
                "consumed" => Proof::Consumed,
                "expired" => Proof::Expired,
                "stale" => Proof::Stale,
                "review_only" => Proof::ReviewOnly,
                "active" => Proof::Active,
                _ => Proof::Unknown,
            },
            requested_seconds_ago: e.requested_seconds_ago,
            handoff_seconds_ago: e.handoff_seconds_ago,
            consumed_seconds_ago: e.consumed_seconds_ago,
        })
    }
}
