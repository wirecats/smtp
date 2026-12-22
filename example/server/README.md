# SMTP server example

Development-only SMTP server built on `smtp.NewServer`. It is not a production
MTA, performs no real mail delivery, and never relays mail.

## Run

Start the server on loopback:

```sh
go run ./example/server
```

Available flags:

- `-addr` — listen address, default `127.0.0.1:2525`
- `-timeout` — per-operation network deadline, default `2m`
- `-max-message` — maximum accepted DATA size in octets, default `1048576`
- `-max-recipients` — maximum recipients per transaction, default `100`
- `-tls-cert` / `-tls-key` — PEM certificate/key enabling `STARTTLS`
- `-auth-user` / `-auth-pass` — enable `AUTH PLAIN LOGIN` with these credentials
- `-require-auth` — reject `MAIL` with 530 until `AUTH` succeeds

Then send a message with the client example:

```sh
go run ./example/client -to one@example.com
```

## Behavior

The example uses `smtp.Server` for session handling and sends accepted DATA
through the handler's streaming `io.Reader` into a fixed-size stack buffer that
is discarded, keeping memory bounded. It advertises `SIZE`, `PIPELINING`,
`ENHANCEDSTATUSCODES`, `CHUNKING`, `8BITMIME`, `SMTPUTF8`, `DSN`, and `HELP`,
enforces recipient and message limits, supports multiple transactions, optional
STARTTLS and AUTH (development credentials via flags), and shuts down cleanly on
`SIGINT`/`SIGTERM`.
