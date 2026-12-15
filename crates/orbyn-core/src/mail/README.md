# Mail

The message model, the designed bodies and the sender boundary. A message's
content is rendered here; the worker supplies the SMTP sender. In production and
`ORBYN_MAIL=log` mode, nothing in a log line carries an address, a code or a
message body; `LogCodes` (`ORBYN_MAIL=log-codes`, allowed only in staging with
invite-only sign-up and no production address) logs verification codes with their
address so staging sign-ups can finish, while never logging links or tokens.

| Module | Owns |
| --- | --- |
| `mod.rs` | `Mail`, the message kinds and the `Sender` boundary |
| `render.rs` | Plain-text and HTML bodies, and the grouping of sign-up codes |
| `render/security.rs` | Environment-labelled signup and device mail, code-free subjects and Account origin checks |
| `dispatch.rs` | Live device requests before SMTP handoff |
