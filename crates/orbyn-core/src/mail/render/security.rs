//! The three security mail frames share one purpose and one safe action.
use super::{Html, Kind, Mail, Rendered, spaced};

const FOOTER: &str = "Orbyn never asks you to send a password or code by email.";

pub(super) fn security(
    mail: &Mail,
    environment: Option<&str>,
    origin: Option<&str>,
) -> Option<Rendered> {
    let value = mail.code.as_deref()?;
    let (label, adjective) = match environment {
        Some("staging") => ("Staging", "staging "),
        Some("production") => ("Production", "production "),
        _ => ("", ""),
    };
    let (heading, detail, warning, action) = match mail.kind {
        Kind::VerifyEmail if !value.is_empty() => (
            "Finish creating your Orbyn account",
            format!(
                "Enter this code in the {adjective}app where you started signing up. It works for 30 minutes."
            ),
            "If you didn’t start this sign-up, ignore this email. No account is created without the code.",
            spaced(value),
        ),
        Kind::ApprovalCode if value.len() == 8 && value.bytes().all(|b| b.is_ascii_digit()) => (
            "Confirm a device for your Orbyn account",
            format!(
                "Enter these eight digits on the {adjective}device that requested them. The code expires in 10 minutes. It cannot unlock encrypted data."
            ),
            "If you didn’t request this code, ignore it and review your devices.",
            value.to_owned(),
        ),
        Kind::ApprovalLink => {
            let (base, id) = value.split_once("/#approve-device=")?;
            if origin != Some(base) || uuid::Uuid::parse_str(id).ok()?.to_string() != id {
                return None;
            }
            let url = url::Url::parse(base).ok()?;
            let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
            if url.origin().ascii_serialization() != base
                || !(url.scheme() == "https" || (local && url.scheme() == "http"))
                || (url.host_str() == Some("account.orbyn.dev")
                    && environment != Some("production"))
                || (url.host_str() == Some("account-staging.orbyn.dev")
                    && environment != Some("staging"))
                || (local && environment == Some("production"))
            {
                return None;
            }
            (
                "Review a new Orbyn device",
                format!(
                    "Open Devices in a trusted {adjective}browser. Check the device and compare all six digits on both screens before confirming."
                ),
                "Opening this link grants no access. If you didn’t request it, ignore this email.",
                value.to_owned(),
            )
        }
        _ => return None,
    };
    let (subject, brand) = if label.is_empty() {
        (heading.to_owned(), "Orbyn Account".to_owned())
    } else {
        (
            format!("[{label}] {heading}"),
            format!("Orbyn Account · {label}"),
        )
    };
    let mut html = Html::branded(&subject, &brand);
    html.heading(heading);
    html.paragraph(&detail);
    if mail.kind == Kind::ApprovalLink {
        html.button(&action, "Review devices");
    } else {
        html.code(&action);
    }
    html.quiet(warning);
    Some(Rendered {
        subject,
        text: format!("{brand}\n\n{heading}\n\n{detail}\n\n{action}\n\n{warning}\n\n{FOOTER}\n"),
        html: html.finish_with(FOOTER),
    })
}
