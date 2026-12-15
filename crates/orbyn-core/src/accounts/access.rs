//! Account-owned sessions and delegation. No credential or redirect is selected.
use super::{
    AccountError, Accounts, AuditAction, Client, Result, Session,
    oauth::{CLIENT, ENGINEERING, SCOPE, WebClient},
};
use chrono::{DateTime, Utc};
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

#[derive(sqlx::FromRow)]
pub struct LiveSession {
    pub id: Uuid,
    pub device_id: Uuid,
    pub last_seen_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(sqlx::FromRow)]
pub struct Grant {
    pub id: Uuid,
    pub device_id: Uuid,
    pub client_id: String,
    pub expires_at: DateTime<Utc>,
}

impl Accounts {
    async fn lock_access(
        &self,
        tx: &mut Transaction<'_, Postgres>,
        session: &Session,
    ) -> Result<()> {
        self.require_trusted_locked(tx, session).await?;
        sqlx::query("SELECT id FROM sessions WHERE id=$1 AND account_id=$2 AND device_id=$3
            AND revoked_at IS NULL AND LEAST(expires_at,hard_expires_at)>clock_timestamp() FOR SHARE")
            .bind(session.id)
            .bind(session.account_id)
            .bind(session.device_id)
            .fetch_optional(&mut **tx).await?.ok_or(AccountError::Unauthorized)?;
        Ok(())
    }

    pub async fn account_access(
        &self,
        session: &Session,
        client: Option<WebClient>,
    ) -> Result<(Vec<LiveSession>, Vec<Grant>)> {
        let mut tx = self.pool.begin().await?;
        self.lock_access(&mut tx, session).await?;
        let sessions = sqlx::query_as("SELECT s.id,s.device_id,s.last_seen_at,LEAST(s.expires_at,s.hard_expires_at) AS expires_at
            FROM sessions s JOIN devices d ON d.id=s.device_id AND d.account_id=s.account_id
            WHERE s.account_id=$1 AND d.state IN ('trusted','pending') AND s.revoked_at IS NULL
            AND LEAST(s.expires_at,s.hard_expires_at)>statement_timestamp()
            ORDER BY s.last_seen_at DESC,s.id")
            .bind(session.account_id).fetch_all(&mut *tx).await?;
        let grants = sqlx::query_as("SELECT g.id,s.device_id,g.client_id,LEAST(g.expires_at,s.expires_at,s.hard_expires_at) AS expires_at
            FROM oauth_grants g JOIN sessions s ON s.id=g.session_id
            JOIN devices d ON d.id=s.device_id AND d.account_id=s.account_id
            WHERE s.account_id=$1 AND g.redirect_uri=$2 AND g.scope=$3
            AND (g.client_id=$4 OR (g.client_id=$5 AND d.app=$5))
            AND s.revoked_at IS NULL AND d.state='trusted'
            AND LEAST(g.expires_at,s.expires_at,s.hard_expires_at)>statement_timestamp()
            ORDER BY expires_at,g.id")
            .bind(session.account_id)
            .bind(client.map(|c| c.redirect_uri))
            .bind(SCOPE)
            .bind(CLIENT)
            .bind(ENGINEERING)
            .fetch_all(&mut *tx).await?;
        tx.commit().await?;
        Ok((sessions, grants))
    }

    pub async fn revoke_grant(
        &self,
        caller: &Client,
        session: &Session,
        client: Option<WebClient>,
        grant: Uuid,
    ) -> Result<()> {
        let mut tx = self.pool.begin().await?;
        Self::refuse_during_deletion_shared(&mut tx, session.account_id).await?;
        self.lock_access(&mut tx, session).await?;
        let result = sqlx::query("DELETE FROM oauth_grants g USING sessions s,devices d
            WHERE g.id=$1 AND s.id=g.session_id AND s.account_id=$2 AND d.account_id=s.account_id AND d.id=s.device_id
            AND g.redirect_uri=$3 AND g.scope=$4 AND (g.client_id=$5 OR (g.client_id=$6 AND d.app=$6))
            AND s.revoked_at IS NULL AND d.state='trusted'
            AND LEAST(g.expires_at,s.expires_at,s.hard_expires_at)>statement_timestamp()")
            .bind(grant)
            .bind(session.account_id)
            .bind(client.map(|c| c.redirect_uri))
            .bind(SCOPE)
            .bind(CLIENT)
            .bind(ENGINEERING)
            .execute(&mut *tx).await?;
        if result.rows_affected() != 1 {
            return Err(AccountError::NotFound);
        }
        self.audit(
            &mut *tx,
            caller,
            Some(session.account_id),
            Some(session.device_id),
            AuditAction::GrantRevoked,
        )
        .await?;
        tx.commit().await?;
        Ok(())
    }
}
