# SMTP client example

Development-only SMTP client built on `smtp.NewClient`. It sends one plaintext
test message, collects no credentials, and is not a production submission
agent.

## Run

Start the server example first:

```sh
go run ./example/server
```

Then send a message:

```sh
go run ./example/client \
  -addr 127.0.0.1:2525 \
  -from sender@example.com \
  -to 'one@example.com,two@example.com' \
  -subject 'Test' \
  -body 'Hello'
```

Available flags:

- `-addr` — server address, default `127.0.0.1:2525`
- `-from` — reverse-path mailbox
- `-to` — comma-separated recipient mailboxes
- `-subject` — `Subject` header value
- `-body` — plaintext body; line endings are normalized to CRLF
- `-ehlo` — domain argument for `EHLO`, default `localhost`
- `-timeout` — per-operation network deadline, default `10s`
- `-starttls` — upgrade with `STARTTLS` after the first `EHLO`
- `-tls-ca` — optional PEM CA bundle for verifying the server certificate
- `-tls-server-name` — optional TLS server name override
- `-auth` — SASL mechanism (`PLAIN` or `LOGIN`), default `PLAIN`
- `-auth-user` / `-auth-pass` — credentials enabling `AUTH`

## Behavior

The example performs greeting, `EHLO`, then builds an `smtp.Message`
(`From`, `Recipients`, `Subject`, `Body`) and sends it with
`Client.SendMessage`: `MAIL FROM`, one or more `RCPT TO`, streaming `DATA`,
and `QUIT`. Message headers and CRLF normalization are handled by the library.
It also handles multiline replies, partial network reads/writes, optional
STARTTLS and AUTH, and cleanly closes the connection.
