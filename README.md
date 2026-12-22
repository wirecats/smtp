# smtp

Transport-independent RFC 5321 SMTP wire syntax for Go 1.27+, with
caller-owned memory and zero-allocation `Encoder`/`Decoder` codecs, plus
optional `Client` and `Server` session libraries built on top of them. The
codecs are the primary API; `Client` and `Server` are secondary conveniences.

Module path: `github.com/wirecats/smtp` (neutral placeholder; package is at the
module root).

## Installation

```sh
go get github.com/wirecats/smtp@latest
```

## Quick start: Encoder and Decoder

`Encoder` and `Decoder` are the codec contexts. Their zero values are ready for
use; `NewEncoder()` and `NewDecoder()` are optional constructors returning
ready-to-use pointers. `NewEncoder(WithSMTPUTF8(true))` /
`NewDecoder(WithSMTPUTF8(true))` enable RFC 6531 UTF-8 validation for envelope
paths and message header values (disabled by default; ASCII only, non-ASCII
returns `ErrUnsupported`). One-shot command/reply/message methods keep no
incremental state between calls (only the codec configuration such as
`WithSMTPUTF8`), while `EncodeData` / `DecodeData` use the object's incremental
DATA state (call `Reset` to start a new DATA stream). DTO types
(`CommandLine`, `Parameter`, `Reply`, `ReplyLine`, `Message`, `Header`) are
plain data structs without methods.

### Encode a command

```go
enc := smtp.NewEncoder()
cmd := smtp.CommandLine{
    Verb: smtp.CommandMAIL,
    Path: []byte("sender@example.com"),
    Params: []smtp.Parameter{
        {Key: []byte("SIZE"), Value: []byte("123"), HasValue: true},
    },
}

size, err := enc.CommandLineLength(&cmd)
if err != nil {
    return err
}

wire := make([]byte, size)
n, err := enc.EncodeCommandLine(wire, &cmd)
if err != nil {
    return err
}
// n == size; wire[:n] == "MAIL FROM:<sender@example.com> SIZE=123\r\n"
```

`CommandLineLength` validates the command and returns the exact encoded size
including CRLF; `MaxCommandLine` is only the RFC upper bound. `EncodeCommandLine`
validates everything before writing, so on error `dst` is untouched. The same
pattern applies to replies (`ReplyLength` then `EncodeReply`) and messages
(`MessageLength` then `EncodeMessage`).

### Decode a command

```go
dec := smtp.NewDecoder()
var cmd smtp.CommandLine
params := make([]smtp.Parameter, 8)

src := []byte("MAIL FROM:<sender@example.com> SIZE=123\r\n")
consumed, err := dec.DecodeCommandLine(src, &cmd, params)
if err != nil {
    return err
}
// consumed == len(src)
// cmd.Verb == []byte("MAIL"), cmd.Path == []byte("sender@example.com")
// params[0].Key == []byte("SIZE"), params[0].Value == []byte("123")
```

Decoded fields and parameters are views into `src` (zero copies); keep the
input buffer unchanged while using them. `len(params)` bounds the number of
ESMTP parameters; if it is too small DecodeCommandLine returns
`ErrDescriptorExhausted` without consuming input. For network streams, append
bytes to your buffer and retry on `ErrIncomplete` (consumed is zero).

### Replies

```go
var reply smtp.Reply
lines := make([]smtp.ReplyLine, 16)
replySrc := []byte("250 2.0.0 OK\r\n")
consumed, err := dec.DecodeReply(replySrc, &reply, lines)
// reply.Code is the first code; reply.Lines are physical lines (views into src)
```

To encode a reply, size the destination with `ReplyLength`:

```go
outReply := smtp.Reply{Code: 250, Text: []byte("2.0.0 OK")}
size, err := enc.ReplyLength(&outReply)
if err != nil {
    return err
}
dst := make([]byte, size)
n, err := enc.EncodeReply(dst, &outReply)
```

### Streaming DATA

```go
enc := smtp.NewEncoder()
dst := make([]byte, 4096)
consumed, written, done, err := enc.EncodeData(dst, srcChunk, false)
// dot-stuffing is applied; handle ErrBufferTooSmall using consumed/written
// and retry with remaining input/same final flag; finish with final=true:
_, written, done, err = enc.EncodeData(dst, nil, true)
```

`DecodeData` is the inverse incremental state machine:

```go
dec := smtp.NewDecoder()
consumed, written, done, err := dec.DecodeData(outChunk, wireChunk)
```

It dot-unstuffs DATA, detects the terminating `.CRLF` line, and returns `done`
without consuming bytes after the terminator. Both streaming codecs keep state
inside the `Encoder`/`Decoder`; call `Reset()` after finishing or after an error
before starting a new DATA stream. Zero values are ready to use, so `NewEncoder()` /
`NewDecoder()` are optional; pass `WithSMTPUTF8(true)` to enable RFC 6531 UTF-8
validation for envelope paths and message headers.

| Method                                                                                 | Purpose                                                               |
|----------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| `(*Encoder).CommandLineLength(*CommandLine) (int, error)`                                      | Exact encoded command length including CRLF.                          |
| `(*Encoder).EncodeCommandLine(dst, *CommandLine) (int, error)`                         | Encode a command line; validates before writing, no partial writes.   |
| `(*Encoder).ReplyLength(*Reply) (int, error)`                                          | Exact encoded reply length including CRLF.                            |
| `(*Encoder).EncodeReply(dst, *Reply) (int, error)`                                     | Encode a single or multiline reply; no partial writes.                |
| `(*Encoder).MessageLength(*Message) (int, error)`                                      | Exact encoded message length including normalized CRLF.               |
| `(*Encoder).EncodeMessage(dst, *Message) (int, error)`                                 | Encode a message into caller-owned dst; no partial writes.            |
| `(*Encoder).ValidateMessage(*Message) error`                                           | Validate message envelope/subject/headers.                            |
| `(*Encoder).ValidateHeaderName(string) error`                                          | Validate an RFC 5322 header name.                                     |
| `(*Encoder).ValidateHeaderValue(string) error`                                         | Validate a header/envelope value against CR/LF injection.             |
| `(*Encoder).ValidateDomain(string) error`                                              | Validate an RFC 5321 domain or address-literal.                       |
| `(*Encoder).ValidateAddressLiteral(string) error`                                      | Validate an RFC 5321 address-literal with surrounding `[...]`.        |
| `(*Encoder).ValidateMailbox(string) error`                                             | Validate an RFC 5321 mailbox without surrounding angle brackets.      |
| `(*Encoder).ValidateCommandArgument(string) error`                                     | Validate printable ASCII command argument text.                       |
| `(*Encoder).ValidateReplyText(string) error`                                           | Validate printable ASCII SMTP reply text.                             |
| `(*Encoder).ValidateBDATArgument(string) error`                                        | Validate a `BDAT` chunk-size argument (with optional `LAST`).         |
| `(*Encoder).ValidateReplyCode(int) error`                                              | Validate a 2xx-5xx SMTP reply code.                                   |
| `(*Encoder).EncodeData(dst, src, final) (consumed, written int, done bool, err error)` | Incremental DATA encode with dot-stuffing and terminator.             |
| `(*Decoder).DecodeCommandLine(src, *CommandLine, []Parameter) (int, error)`            | Decode one command line; `len(params)` bounds parameter descriptors.  |
| `(*Decoder).DecodeReply(src, *Reply, []ReplyLine) (int, error)`                        | Decode one reply; `len(lines)` bounds physical lines.                 |
| `(*Decoder).DecodeData(dst, src) (consumed, written int, done bool, err error)`        | Incremental DATA decode with dot-unstuffing and terminator detection. |
| `(*Encoder).Reset()`, `(*Decoder).Reset()`                                             | Reset incremental DATA state without allocation.                      |

`CommandLine` fields: `Verb []byte`, `Argument`, `Path`, `Params`.
`Verb` is the command word bytes (for example `[]byte("MAIL")`). On
decode it is a view into `src` with the original case preserved. Encoding
validates that the command word is alphabetic and emits it in uppercase.
Unknown commands are represented directly by their `Verb` bytes without an
enum or classification step. Recognized command words are exported as `[]byte`
slices ready for `CommandLine.Verb`:
`CommandEHLO`, `CommandHELO`, `CommandMAIL`,
`CommandRCPT`, `CommandDATA`, `CommandRSET`, `CommandNOOP`, `CommandQUIT`,
`CommandVRFY`, `CommandEXPN`, `CommandHELP`, `CommandSTARTTLS`, `CommandAUTH`,
`CommandBDAT`. Treat them as read-only convention variables: codec parsing compares
against ASCII string literals, so mutating them does not affect codec
recognition, but `Client` uses these slices when building outgoing commands.

`STARTTLS`, `AUTH`, `BDAT`/`CHUNKING`, `8BITMIME`, `SMTPUTF8`, and `DSN` have
session semantics in `Client`/`Server` (see below). Codecs validate UTF-8
envelope/header content only when `WithSMTPUTF8(true)` is passed to `NewEncoder`/`NewDecoder`. MIME/RFC 5322
parsing, DNS, delivery queues, DKIM, SPF, and persistence are out of scope.

## Runnable examples

- [`example/server`](example/server) — development SMTP server using `smtp.NewServer`
- [`example/client`](example/client) — development SMTP client using `smtp.NewClient`

Each directory has its own README with flags and run instructions.

## Client and Server (secondary API)

These session helpers are built on the codecs and handle connection framing,
extensions, timeouts, and recovery. They are optional: use the codecs above for
wire-level SMTP syntax without a session.

### Server quick start

```go
srv := smtp.NewServer(smtp.ServerConfig{
Hostname: "localhost",
Handler: smtp.HandlerFunc(func (_ context.Context, _ smtp.Envelope, data io.Reader) error {
_, err := io.Copy(io.Discard, data)
return err
}),
})

err := srv.ListenAndServe(ctx, "127.0.0.1:2525")
```

`Serve(ctx, ln)` accepts connections on an existing `net.Listener`, and
`ServeConn(ctx, conn)` handles one connection. The handler can return
`&smtp.ReplyError{Code: 550, Text: "..."}` to reject a message.

### Client quick start

```go
c := smtp.NewClient(conn, smtp.ClientConfig{LocalName: "localhost"})
defer c.Close()

if err := c.ReadGreeting(); err != nil {
return err
}

if err := c.Ehlo(""); err != nil {
return err
}

if err := c.SendMessage(&smtp.Message{
From:       "sender@example.com",
Recipients: []string{"rcpt@example.com"},
Subject:    "Test",
Body:       []byte("Hello"),
}); err != nil {
return err
}

if err := c.Quit(); err != nil {
return err
}
```

There are also lower-level methods: `MailFrom`, `RcptTo`, `Data`, `Send`,
`Helo`, `Noop`, `Rset`, `Exec`, `ReadReply`, `LastReply`.

### Client API

`NewClient(conn net.Conn, cfg ...ClientConfig) *Client`

`ClientConfig`: `LocalName` (default `"localhost"`), `Timeout` (default 30s),
`DisableAutoRSET` (default `false`; disables automatic `RSET` in `Send`/`SendMessage`
after pre-DATA failures, leaving reset/discard responsibility to the caller).

`conn` must be a reliable byte stream (TCP, TLS, Unix stream, or `net.Pipe`);
UDP and other datagram transports are unsupported.

`ReadGreeting`, `Ehlo`, `Helo`, `StartTLS`, `MailFrom`, `RcptTo`, `Data`,
`DataBDAT`, `Send`, `SendPipelined`, `SendMessage`, `SendBDAT`, `Pipeline`,
`Auth`, `AuthPlain`, `AuthLogin`, `Exec`, `ReadReply`, `LastReply`,
`Capabilities`, `Supports`, `Noop`, `Rset`, `Quit`, `Close` (`Close` is
idempotent).

`Pipeline(commands ...*CommandLine) ([]int, error)` encodes and sends commands in one
batch and returns their reply codes. `SendPipelined(from, recipients, r)` sends
`MAIL`, all `RCPT`, and `DATA` together (RFC 2920), reads replies up to `354`,
then streams `r` as DATA content; it requires the server to advertise
`PIPELINING`. If some recipients are rejected while others are accepted and the
server returns `354`, the client closes the connection to abort safely.
Unsupported `PIPELINING` returns `ErrUnsupported`.

`DataBDAT` streams an `io.Reader` as raw `BDAT <size>` chunks (no dot-stuffing)
and finishes with `BDAT <size> LAST`; it requires the server to advertise
`CHUNKING` (otherwise `ErrUnsupported`). `SendBDAT` does MAIL/RCPT plus
`DataBDAT` and recovers transaction errors like `Send`. Empty input sends
`BDAT 0 LAST`.

For `SendMessage`, non-ASCII envelope/headers require `SMTPUTF8` and any 8-bit
header/body data requires `8BITMIME`; if the server did not advertise the
needed extension, `ErrUnsupported` is returned before the transaction starts.
When both are advertised, `SendMessage` adds `SMTPUTF8` and/or `BODY=8BITMIME`
to `MAIL FROM` automatically. `Send`/`SendPipelined` similarly add `SMTPUTF8`
when the envelope contains non-ASCII (and `BODY=8BITMIME` when available);
`SendBDAT` adds `SMTPUTF8` when the envelope contains non-ASCII. The caller
remains responsible for the opaque stream's header/content encoding.
Raw `io.Reader` content in `Send`/`SendBDAT` is not scanned. Low-level
`MailFrom`/`RcptTo` take caller-supplied parameters.

`Auth(mechanism, username, password)` supports `PLAIN` and `LOGIN`
(case-insensitive); `AuthPlain`/`AuthLogin` are convenience wrappers. Plain
uses an initial response with an empty authorization identity (`\0user\0pass`);
Login handles the server's `334` username/password challenges. Successful
authentication requires reply `235`; failure reply codes (for example `535`) are
returned as `*ReplyError`. Unsupported mechanisms return `ErrUnsupported`.

On the server, `Authenticator` is an interface with
`Authenticate(ctx, mechanism, username, password) error` (or
`AuthenticatorFunc`). `AUTH` is advertised as `AUTH PLAIN LOGIN` only when an
authenticator is configured. The server replies `235` on success, `334` for
challenges, `535` on rejected credentials, `530` for `MAIL` when `RequireAuth`
is set and authentication is missing, `502` when AUTH is not configured, `504`
for an unrecognized mechanism, `501` for invalid base64, and `503` for bad
sequence/duplicate AUTH. Authentication state is cleared by a TLS
upgrade; transactions are reset on successful AUTH.

`StartTLS(config *tls.Config)` requires `STARTTLS` to have been advertised by
the latest successful `EHLO` (otherwise it returns `ErrStartTLSUnavailable`),
sends `STARTTLS`, requires `220`, performs the TLS handshake, closes the
connection on handshake/transport failure, and clears capabilities. Call `Ehlo`
again after a successful upgrade. The server advertises `STARTTLS` only when
`TLSConfig` is set and before TLS is established; it requires EHLO/HELO before
`STARTTLS`, rejects `STARTTLS` during a transaction or after TLS is active, and
after the handshake forgets the previous greeting/transaction state.

After a successful `EHLO`, `Capabilities()` returns a copy of parsed extension
capabilities (`Capability{Keyword, Params}` in reply order, uppercase keywords,
first occurrence wins for duplicates) and `Supports(keyword)` checks a keyword
case-insensitively. Capabilities are cleared at the start of a new `EHLO`, on
`HELO`, and on `RSET`.

High-level `Send`, `SendPipelined`, `SendMessage`, and `SendBDAT` automatically
recover pre-DATA transaction failures (synchronous 4xx/5xx rejection, local
command encoding error, or a rejected `DATA`/chunk command): they send `RSET` and
return the original error. Set
`ClientConfig.DisableAutoRSET` to skip that automatic `RSET` and keep control
over resetting the transaction. If `RSET` fails, or on transport/protocol errors
and reply `421`, the connection is closed and the client is unusable. Low-level
methods (`MailFrom`, `RcptTo`, `Data`, `Exec`) do not perform implicit `RSET`.

Once `354` is received, any local failure while streaming the body (reader
error, encode/line-limit error, write error, or missing final CRLF) closes the
connection and poisons the client; it never sends `RSET` or a terminating dot,
and later operations fail without writing to the wire. A negative final SMTP
reply after a complete DATA transfer leaves the session synchronized except for
`421`, which closes the connection. If the terminating dot was sent but the
final reply could not be read, `Data`/`Send`/`SendMessage` return an error
wrapping `ErrDeliveryUnknown`: delivery outcome is unknown and retrying can
create a duplicate.

### Message

```go
type Header struct {
	Name  string
	Value string
}

type Message struct {
	From       string
	Recipients []string
	Subject    string
	Headers    []Header
	Body       []byte
}

func (*Encoder) MessageLength(m *Message) (int, error)
func (*Encoder) EncodeMessage(dst []byte, m *Message) (int, error)
```

`Message` is a convenience structure for a simple plaintext message.
`(*Encoder).ValidateMessage`, `ValidateHeaderName`, and `ValidateHeaderValue`
reject CR/LF injection and invalid header names with `ErrInvalidSyntax`.
`(*Encoder).MessageLength` returns the exact encoded size including canonical
CRLF line endings; the caller can size a buffer with it:

```go
enc := smtp.NewEncoder()
size, err := enc.MessageLength(msg)
dst := make([]byte, size)
written, err := enc.EncodeMessage(dst, msg)
```

`EncodeMessage` validates before writing, returns `ErrBufferTooSmall` without
partial writes when dst is too small, emits `From`, `To`, and `Subject` headers
followed by `Headers`, normalizes body line endings to canonical CRLF, and
rejects CR/LF injection with `ErrInvalidSyntax`. `ValidateMessage` validates
`From` (unless empty for the null reverse path) and every recipient as RFC 5321
mailboxes, so invalid paths fail before `MAIL`/`RCPT` starts; it also rejects
any encoded header line or normalized body line longer than 998 octets
(excluding CRLF) with `ErrLimitExceeded`; header folding and MIME encoding are
not performed, so callers must pre-fold/encode long values (including long `To`
recipient lists). Non-ASCII header values require `WithSMTPUTF8(true)` on the
Encoder. `Client.SendMessage` uses the same validation before starting MAIL and
streams the same encoding directly into DATA without building a full message
buffer in memory. Core codecs still treat mail data as opaque bytes.

### Server API

`NewServer(cfg ...ServerConfig) *Server`

`ServerConfig`: `Hostname` (default `"localhost"`; empty, >255 octets, or invalid
domain/address-literal values also fall back to `"localhost"`), `Timeout`
(default 2m per I/O operation), `SessionTimeout`, `TransactionTimeout`,
`DataTimeout`, `DrainTimeout` (optional total deadlines; zero disables),
`MaxConnections` (optional concurrent connection limit; excess receives 421),
`MaxMessageSize` (default 1 MiB; negative disables SIZE),
`MaxRecipients` (default 100), `TLSConfig` (non-nil enables STARTTLS),
`Authenticator` (non-nil enables `AUTH PLAIN LOGIN` and advertises it in EHLO),
`RequireAuth` (rejects `MAIL` with 530 until authentication succeeds),
`Disable8BITMIME`, `DisableSMTPUTF8`, `DisableDSN` (extension opt-outs; all
three are enabled and advertised by default), `Handler`.

`Serve(ctx, ln)`, `ListenAndServe(ctx, addr)`, `ServeConn(ctx, conn)`.

`Serve` takes ownership of `ln` and always closes it before returning after
starting a run; if another `Serve` is already active it returns an error without
closing `ln` (caller retains ownership). `ListenAndServe` closes its newly opened
listener if the server is already serving. Cancellation or an `Accept` failure
closes the listener/active connections, cancels the handler context on every
stop path before waiting, and waits for handlers to exit; the same `Server` can
be served again sequentially. `ServeConn` keeps its caller-owned behavior and
is not force-closed by context cancellation.

`MessageHandler` errors are normally translated into SMTP replies (including
fallback 451) and do not terminate the session; `ServeConn` returns only
session-level transport, framing/timeout, or DATA-stream errors. A single
`MessageHandler` instance may be called concurrently for different connections
and must be safe for concurrent use. Invalid `*ReplyError` values from a handler
(nil, non-4xx/5xx codes, or invalid reply text) are logged and replaced by 451.
Exported command-word variables (`CommandEHLO`, `CommandMAIL`, etc.) are treated as read-only
conventions; codec recognition uses ASCII string literals internally, so mutating
them does not change codec parsing, though `Client` uses them to build outgoing
commands.

Deadlines: `Timeout` is applied per network read/write; `SessionTimeout` bounds
the whole connection, `TransactionTimeout` runs from accepted `MAIL` until
transaction completion/reset, `DataTimeout` bounds the DATA/BDAT content phase
(including draining), and `DrainTimeout` starts when `MaxMessageSize` is
exceeded while draining an oversized message. On an expired read/session
deadline the server attempts to send `421 4.4.1 Timeout` before closing.
`Accept` timeouts are retried with bounded exponential backoff (the deprecated
`Temporary` heuristic is not used). A nil
`Handler` and `ServeConn` still obey the per-operation and configured deadlines;
`ServeConn` is not included in `MaxConnections`.

The server advertises `PIPELINING` and batches replies for already-buffered
pipelined commands into one write (flushing before blocking reads and before
interactive transitions such as `STARTTLS` handshake, DATA content, AUTH
challenges; batching buffer is bounded by the session output buffer and flushes
as needed).

The server advertises `STARTTLS` in EHLO when `TLSConfig` is configured, before
TLS is established. `STARTTLS` is rejected with `502` when not configured and
with `503` when sent before EHLO/HELO, during a transaction, or after TLS is
already active. After a successful handshake, greeting and transaction state are
reset, so a new `EHLO`/`HELO` is required.

`MessageHandler` receives `Envelope{From, Recipients}` and a streaming
`io.Reader`. If the connection closes before the DATA terminator, reading
returns `io.ErrUnexpectedEOF` (not `io.EOF`), and handlers must commit a message
only after the stream is read to completion without error. Returning nil accepts
(250); a 4xx/5xx `*ReplyError` selects that reply; other errors produce 451. A handler panic is recovered, logged with a
stack trace, and answered with 451 after DATA is drained, without killing the
session or server. Early handler returns are drained safely.
Exceeding `MaxMessageSize` returns `ErrMessageTooLarge` from the reader and
produces 552 without closing the session. A syntax error in DATA produces one
`500 5.5.2 Syntax error` reply and closes the session; exceeding the DATA line
limit produces `552` and also closes the session. `SIZE` values must be 1–20 digits and must not exceed
`MaxMessageSize`; when `MaxMessageSize` is negative, `SIZE` is not advertised
and the `SIZE` MAIL parameter is rejected with 555. In response to `EHLO` the
server advertises the hostname line plus `SIZE`, `PIPELINING`,
`ENHANCEDSTATUSCODES`, `CHUNKING`, `HELP`, `8BITMIME`, `SMTPUTF8`, and `DSN`
(the last three unless disabled), plus `AUTH PLAIN LOGIN` when configured and
`STARTTLS` when TLS is configured and not yet established. `BDAT <size> [LAST]` reads exactly `size` raw message octets,
streams them to the handler, replies `250` per chunk, and finalizes on `LAST`
with 250 or the handler's reply/error; `503` is returned for invalid sequence
(`RCPT`/`DATA` after BDAT started, BDAT without MAIL/RCPT), `552` for
`MaxMessageSize`/size overflow, and truncated chunks close the session without
accepting the message.

MAIL parameters: `SIZE`, `BODY=7BIT` or `BODY=8BITMIME` (`BINARYMIME` returns
555), `SMTPUTF8` (no value), `RET=FULL|HDRS`, `ENVID=<value>`. RCPT parameters:
`NOTIFY=NEVER|SUCCESS,FAILURE,DELAY` (NEVER alone, no duplicates),
`ORCPT=<type>;<address>`. Unsupported/disabled parameters return 555 and invalid
values 501. Non-ASCII MAIL/RCPT addresses are accepted only when `SMTPUTF8`
was set on MAIL (otherwise 553); if `DisableSMTPUTF8` is set the SMTPUTF8
parameter returns 555. DATA remains opaque octets: 8-bit octets are accepted
(8BITMIME is advertised by default), and SMTPUTF8 header conformance is not
enforced on the server's DATA stream. DSN parameters are validated but not
passed to `MessageHandler`.
Malformed or overlong command lines receive one `500 5.5.2 Syntax error` reply
and the remainder of the line is discarded through LF before parsing resumes,
independent of how the input is split across reads.

## Ownership and lifetime

| Data                                  | Lifetime                                                                    |
|---------------------------------------|-----------------------------------------------------------------------------|
| `CommandLine.Verb`, `Argument`, `Path` | Aliases `src`; valid while `src` is unchanged.                              |
| `Parameter.Key`, `Parameter.Value`    | Aliases `src`; stored in caller's `params` slice.                           |
| `ReplyLine.Text`                      | Aliases `src`; stored in caller's `lines` slice.                            |
| `Client.LastReply()` views            | Valid until the next client operation that reads a reply.                   |
| `Envelope` in `MessageHandler`        | Valid only during `HandleMessage`; copy to retain.                          |
| `EncodeMessage` destination           | Caller-owned `[]byte` sized with `MessageLength`; no hidden allocation.     |
| `Encoder` / `Decoder`                 | DTO fields/views plus scalar DATA state; `Reset` reuses without allocation. |

`DecodeCommandLine` and `DecodeReply` reset the destination and clear all supplied
descriptor entries before decoding and on error. `ServerConfig` is copied by
`NewServer`.

Client and server input buffers use a base slice with start/end indices and
compact unread data only when tail space is insufficient. Buffers grow
dynamically when needed (for example client multiline replies beyond 4 KiB) and
retain capacity across the session, so long sessions do not reallocate on every
reply/command. Server replies are encoded directly from strings without a
per-reply `[]byte` conversion, and DATA is decoded directly into the handler's
buffer instead of an intermediate buffer.

## Limits

| Limit                     | Value                                                  |
|---------------------------|--------------------------------------------------------|
| Command line / reply line | 512 octets including CRLF                              |
| DATA text line            | 1000 octets including CRLF, excluding transparency dot |
| Path                      | 256 octets including `<>`                              |
| Local-part / domain       | 64 / 255 octets                                        |

Address literals are validated strictly: IPv4 dotted-quad, RFC 5321
`IPv6:...` syntax (including compressed forms and embedded IPv4), and
`tag:content` general literals. Non-ASCII content returns `ErrUnsupported`.
Source routes (`@a,@b:user@c`) are rejected with `ErrInvalidSyntax`; mailboxes
must contain a single `local@domain` without A-d-l routing. Decoder path
scanning is bracket-aware, so a `>` inside a general address literal such as
`a@[tag:x>y]` round-trips correctly. The special `RCPT TO:<Postmaster>` form
without a domain is accepted case-insensitively for RCPT only; MAIL still
requires a full mailbox.

`DecodeReply` accepts a final reply line containing only a three-digit code
(`250\r\n`) as empty reply text (RFC 5321 §4.2); longer lines still require a
space or hyphen delimiter. `DecodeData` implements compatible RFC 5321 §4.5.2
transparency: `..` unstuffs to `.`, a single leading `.` followed by text is
removed (`.x` -> `x`), a lone `.CRLF` line terminates DATA, and bare LF remains
invalid.

## Errors

| Error                    | Meaning / recovery                                                                                                                |
|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------|
| `ErrIncomplete`          | Need more input; consumed=0, destination reset; append and retry.                                                                 |
| `ErrBufferTooSmall`      | Destination too small; command/reply encoders make no partial writes. DATA reports partial `consumed`/`written` and is resumable. |
| `ErrInvalidSyntax`       | Malformed syntax, delimiter, code, line ending, or injection.                                                                     |
| `ErrLimitExceeded`       | RFC 5321 fixed limit exceeded.                                                                                                    |
| `ErrDescriptorExhausted` | `params`/`lines` slice too small; retry with more descriptors.                                                                    |
| `ErrUnsupported`         | Unsupported/disabled extension or non-ASCII content without UTF-8 support (for example SMTPUTF8).                                  |
| `ErrStartTLSUnavailable` | `Client.StartTLS` called without `STARTTLS` in the latest successful `EHLO` reply.                                                |
| `ErrDeliveryUnknown`     | DATA terminator was sent but the final server reply was lost; delivery outcome is unknown (retry may duplicate).                 |
| `ErrMessageTooLarge`     | Server handler read exceeded `MaxMessageSize`; server drains DATA and replies 552.                                                |
| `ErrInvalidArgument`     | Nil pointer/conn/listener or invalid `CommandLine`.                                                                                   |

Client methods return `*ReplyError` on unexpected SMTP reply codes.

## Verification

Tested with `go1.27.0`, `linux/amd64`, AMD Ryzen 7 9800X3D:

- `go test ./...`, `go test -race ./...`, `make lint` — pass (`0 issues`).
- Core allocation tests: exactly **0 allocs** for encode/decode/reset, fragmented,
  malformed, insufficient-capacity, and descriptor-exhaustion paths.
- All 20 core benchmarks: **0 B/op, 0 allocs/op**.
- Client message-assembly benchmarks (1 MiB short/long lines) and
  `BenchmarkAuditSend` scenarios: **0 B/op, 0 allocs/op**.
- Fuzzing (30s each): `FuzzDecodeCommandLine`, `FuzzDecodeReply`, `FuzzDecodeData`
  pass; round-trip fuzz targets pass.

### Benchmark results

Command: `go test -run '^$' -bench . -benchmem .` (2026-12-22, `GOMAXPROCS=16`).
`SetBytes` is computed from `CommandLineLength`/`ReplyLength` (not hard-coded).
Total run time: `35.831s`.

| Benchmark | ns/op | MB/s | B/op | allocs/op |
|-------------------------------------------|--------:|--------:|------:|----------:|
| `BenchmarkEncodeCommandLineMail` | 51.24 | 1405.13 | 0 | 0 |
| `BenchmarkEncodeCommandLineNearLimit` | 288.0 | 1777.57 | 0 | 0 |
| `BenchmarkDecodeCommandLineMail` | 113.0 | 637.41 | 0 | 0 |
| `BenchmarkDecodeCommandLineNearLimit` | 415.2 | 1233.08 | 0 | 0 |
| `BenchmarkDecodeCommandLineMalformed` | 23.74 | 926.63 | 0 | 0 |
| `BenchmarkDecodeCommandLineInsufficientDescriptors` | 50.07 | 579.17 | 0 | 0 |
| `BenchmarkEncodeReplySingle` | 10.72 | 1305.63 | 0 | 0 |
| `BenchmarkDecodeReplySingle` | 17.16 | 815.91 | 0 | 0 |
| `BenchmarkEncodeReplyMultiline` | 43.93 | 1411.37 | 0 | 0 |
| `BenchmarkDecodeReplyMultiline` | 58.96 | 1051.60 | 0 | 0 |
| `BenchmarkDecodeReplyMalformed` | 31.68 | 915.45 | 0 | 0 |
| `BenchmarkDecodeReplyInsufficientDescriptors` | 27.17 | 773.01 | 0 | 0 |
| `BenchmarkEncodeData` | 4005 | 1033.12 | 0 | 0 |
| `BenchmarkDecodeData` | 3303 | 1254.25 | 0 | 0 |
| `BenchmarkDecodeDataFragmented` | 46.25 | 454.03 | 0 | 0 |
| `BenchmarkEncodeDataFragmented` | 48.21 | 352.59 | 0 | 0 |
| `BenchmarkEncodeDataInsufficientCapacity` | 2.105 | — | 0 | 0 |
| `BenchmarkDecodeDataMalformed` | 5.641 | 1595.58 | 0 | 0 |
| `BenchmarkDecodeDataInsufficientCapacity` | 1.770 | 5648.93 | 0 | 0 |
| `BenchmarkReuseCommand` | 119.8 | 408.92 | 0 | 0 |
| `BenchmarkClientSendMessageShortLines` | 1851983 | 566.18 | 0 | 0 |
| `BenchmarkClientSendMessageLongLines` | 1746813 | 600.26 | 0 | 0 |
| `BenchmarkAuditSend/ShortMessage` | 626.1 | 20.76 | 0 | 0 |
| `BenchmarkAuditSend/ManyLineBreaks` | 304979 | 322.33 | 0 | 0 |
| `BenchmarkAuditSend/LongLines` | 1805473 | 580.76 | 0 | 0 |
| `BenchmarkClientServerSendMessage` | 11400 | 1.14 | 2350 | 37 |
| `BenchmarkClientServerTransactions/Small/nil-handler` | 11038 | 1.18 | 2336 | 37 |
| `BenchmarkClientServerTransactions/Small/io-copy` | 11199 | 1.16 | 2356 | 37 |
| `BenchmarkClientServerTransactions/1MiB/nil-handler` | 3243808 | 323.24 | 67883 | 1061 |
| `BenchmarkClientServerTransactions/1MiB/io-copy` | 3078925 | 340.55 | 68084 | 1061 |
