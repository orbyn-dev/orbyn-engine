//! Construct both bodies for the configured site and submit over TLS.
use super::*;

impl Sender for Smtp {
    fn handoff(&self) -> Option<orbyn_core::mail::Handoff> {
        Some(orbyn_core::mail::Handoff::RelayAccepted)
    }
    fn send<'a>(&'a self, mail: &'a Mail) -> SendFuture<'a> {
        Box::pin(async move {
            // An address that cannot be parsed will not parse later either.
            let to: Mailbox = mail.to.parse().map_err(|_| SendError {
                reason: "the address is not an email address".to_owned(),
                permanent: true,
            })?;
            // Subject, plain text and HTML, sent together as designed. A message without the value
            // its kind needs cannot be sent.
            let rendered = mail
                .render_for(self.environment.as_deref(), self.account_url.as_deref())
                .ok_or_else(|| SendError {
                    reason: mail.cannot_build_reason().to_owned(),
                    permanent: true,
                })?;
            let message = Message::builder()
                .from(self.from.clone())
                .to(to)
                .subject(rendered.subject)
                .multipart(MultiPart::alternative_plain_html(
                    rendered.text,
                    rendered.html,
                ))
                .map_err(|error| SendError {
                    reason: format!(
                        "the message couldn't be built (the mail library refused it: {})",
                        scrub_for(&error.to_string(), &mail.to)
                    ),
                    permanent: true,
                })?;
            match self.transport.send(message).await {
                Ok(_) => Ok(()),
                Err(error) if error.is_permanent() => Err(SendError {
                    reason: refused_for_good(&error, &mail.to),
                    permanent: true,
                }),
                Err(_) => Err(SendError {
                    reason: "the mail server did not take the message".to_owned(),
                    permanent: false,
                }),
            }
        })
    }
}
