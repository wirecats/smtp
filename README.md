# smtp

Transport-independent RFC 5321 SMTP wire syntax for Go 1.27+, with
caller-owned memory and zero-allocation codecs, plus reusable `Client` and
`Server` libraries.

Module path: `github.com/wirecats/smtp` (neutral placeholder; package is at the
module root).

## Installation

```sh
go get github.com/wirecats/smtp@latest
```

## Runnable examples

- [`example/server`](example/server) — development SMTP server using `smtp.NewServer`
- [`example/client`](example/client) — development SMTP client using `smtp.NewClient`

Each directory has its own README with flags and run instructions.

## Quick start

### Server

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

### Client

```go
c := smtp.NewClient(conn, smtp.ClientConfig{LocalName: "localhost"})
defer c.Close()

c.ReadGreeting()
c.Ehlo("")
c.SendMessage(&smtp.Message{
From:       "sender@example.com",
Recipients: []string{"rcpt@example.com"},
Subject:    "Test",
Body:       []byte("Hello"),
})
c.Quit()
```

There are also lower-level methods: `MailFrom`, `RcptTo`, `Data`, `Send`,
`Helo`, `Noop`, `Rset`, `Exec`, `ReadReply`, `LastReply`.

### Codecs

`Encoder` and `Decoder` are the codec contexts. Their zero values are ready for
use; `NewEncoder()` and `NewDecoder()` are optional constructors returning
ready-to-use pointers. One-shot command/reply/message methods are stateless,
while `EncodeData` /
`DecodeData` use the object's incremental DATA state (call `Reset` to start a
new DATA stream). DTO types (`Command`, `Parameter`, `Reply`, `ReplyLine`,
`Message`, `Header`) are plain data structs without methods.

| Method                                                                                 | Purpose                                                               |
|----------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| `(*Encoder).CommandLength(*Command) (int, error)`                                      | Exact encoded command length including CRLF.                          |
| `(*Encoder).EncodeCommand(dst, *Command) (int, error)`                                 | Encode a command line; validates before writing, no partial writes.   |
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
| `(*Decoder).DecodeCommand(src, *Command, []Parameter) (int, error)`                    | Decode one command line; `len(params)` bounds parameter descriptors.  |
| `(*Decoder).DecodeReply(src, *Reply, []ReplyLine) (int, error)`                        | Decode one reply; `len(lines)` bounds physical lines.                 |
| `(*Decoder).DecodeData(dst, src) (consumed, written int, done bool, err error)`        | Incremental DATA decode with dot-unstuffing and terminator detection. |
| `(*Encoder).Reset()`, `(*Decoder).Reset()`                                             | Reset incremental DATA state without allocation.                      |

`Command` fields: `Command []byte`, `Argument`, `Path`, `Params`.
`Command` is the raw command word bytes (for example `[]byte("MAIL")`). On
decode it is a view into `src` with the original case preserved. Encoding
validates that the command word is alphabetic and emits it in uppercase.
Unknown commands are represented directly by their `Command` bytes without an
enum or classification step. Recognized command words are exported as
read-only fixed-size byte arrays (use `EHLO[:]` for a `[]byte` view):
`EHLO`, `HELO`, `MAIL`,
`RCPT`, `DATA`, `RSET`, `NOOP`, `QUIT`,
`VRFY`, `EXPN`, `HELP`, `STARTTLS`, `AUTH`,
`BDAT`.

`STARTTLS`, `AUTH`, and `BDAT` are recognized syntactically only; their
protocol semantics are not implemented. Non-ASCII SMTPUTF8 content returns
`ErrUnsupported`. MIME/RFC 5322 parsing, DNS, delivery queues, DKIM, SPF, and
persistence are out of scope.

### Client

`NewClient(conn net.Conn, cfg ...ClientConfig) *Client`

`ClientConfig`: `LocalName` (default `"localhost"`), `Timeout` (default 30s).

`conn` must be a reliable byte stream (TCP, TLS, Unix stream, or `net.Pipe`);
UDP and other datagram transports are unsupported.

`ReadGreeting`, `Ehlo`, `Helo`, `MailFrom`, `RcptTo`, `Data`, `Send`,
`SendMessage`, `Exec`, `ReadReply`, `LastReply`, `Noop`, `Rset`, `Quit`,
`Close`.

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
var enc smtp.Encoder
size, err := enc.MessageLength(msg)
dst := make([]byte, size)
written, err := enc.EncodeMessage(dst, msg)
```

`EncodeMessage` validates before writing, returns `ErrBufferTooSmall` without
partial writes when dst is too small, emits `From`, `To`, and `Subject` headers
followed by `Headers`, normalizes body line endings to canonical CRLF, and
rejects CR/LF injection with `ErrInvalidSyntax`. `Client.SendMessage` streams
the same encoding directly into DATA without building a full message buffer in
memory. Core codecs still treat mail data as opaque bytes.

### Server

`NewServer(cfg ...ServerConfig) *Server`

`ServerConfig`: `Hostname` (default `"localhost"`; empty, >255 octets, or invalid
domain/address-literal values also fall back to `"localhost"`), `Timeout`
(default 2m), `MaxMessageSize` (default 1 MiB; negative disables SIZE),
`MaxRecipients` (default 100), `Handler`.

`Serve(ctx, ln)`, `ListenAndServe(ctx, addr)`, `ServeConn(ctx, conn)`.

`MessageHandler` receives `Envelope{From, Recipients}` and a streaming
`io.Reader`. Returning nil accepts (250); a 4xx/5xx `*ReplyError` selects that
reply; other errors produce 451. Early handler returns are drained safely.
Exceeding `MaxMessageSize` returns `ErrMessageTooLarge` from the reader and
produces 552. The server advertises only `SIZE` and `PIPELINING`.

## Ownership and lifetime

| Data                                  | Lifetime                                                                    |
|---------------------------------------|-----------------------------------------------------------------------------|
| `Command.Command`, `Argument`, `Path` | Aliases `src`; valid while `src` is unchanged.                              |
| `Parameter.Key`, `Parameter.Value`    | Aliases `src`; stored in caller's `params` slice.                           |
| `ReplyLine.Text`                      | Aliases `src`; stored in caller's `lines` slice.                            |
| `Client.LastReply()` views            | Valid until the next client operation that reads a reply.                   |
| `Envelope` in `MessageHandler`        | Valid only during `HandleMessage`; copy to retain.                          |
| `EncodeMessage` destination           | Caller-owned `[]byte` sized with `MessageLength`; no hidden allocation.     |
| `Encoder` / `Decoder`                 | DTO fields/views plus scalar DATA state; `Reset` reuses without allocation. |

`DecodeCommand` and `DecodeReply` reset the destination and clear all supplied
descriptor entries before decoding and on error. `ServerConfig` is copied by
`NewServer`.

## Limits

| Limit                     | Value                                                  |
|---------------------------|--------------------------------------------------------|
| Command line / reply line | 512 octets including CRLF                              |
| DATA text line            | 1000 octets including CRLF, excluding transparency dot |
| Path                      | 256 octets including `<>`                              |
| Local-part / domain       | 64 / 255 octets                                        |

## Errors

| Error                    | Meaning / recovery                                                                                                                |
|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------|
| `ErrIncomplete`          | Need more input; consumed=0, destination reset; append and retry.                                                                 |
| `ErrBufferTooSmall`      | Destination too small; command/reply encoders make no partial writes. DATA reports partial `consumed`/`written` and is resumable. |
| `ErrInvalidSyntax`       | Malformed syntax, delimiter, code, line ending, or injection.                                                                     |
| `ErrLimitExceeded`       | RFC 5321 fixed limit exceeded.                                                                                                    |
| `ErrDescriptorExhausted` | `params`/`lines` slice too small; retry with more descriptors.                                                                    |
| `ErrUnsupported`         | Unsupported extension semantics (for example SMTPUTF8).                                                                           |
| `ErrMessageTooLarge`     | Server handler read exceeded `MaxMessageSize`; server drains DATA and replies 552.                                                |
| `ErrInvalidArgument`     | Nil pointer/conn/listener or invalid `Command`.                                                                                   |

Client methods return `*ReplyError` on unexpected SMTP reply codes.

## Verification

Tested with `go1.27.0`, `linux/amd64`, AMD Ryzen 7 9800X3D:

- `go test ./...`, `go test -race ./...`, `make lint` — pass (`0 issues`).
- Core allocation tests: exactly **0 allocs** for encode/decode/reset, fragmented,
  malformed, insufficient-capacity, and descriptor-exhaustion paths.
- All 20 core benchmarks: **0 B/op, 0 allocs/op**.
- Fuzzing (30s each): `FuzzDecodeCommand`, `FuzzDecodeReply`, `FuzzDecodeData`
  pass; round-trip fuzz targets pass.

### Benchmark results

Command: `go test -run '^$' -bench . -benchmem .` (2026-12-22, `GOMAXPROCS=16`).

| Benchmark                                       | ns/op |    MB/s | B/op | allocs/op |
|-------------------------------------------------|------:|--------:|-----:|----------:|
| `BenchmarkEncodeCommandMail`                    | 54.65 | 1171.03 |    0 |         0 |
| `BenchmarkEncodeCommandNearLimit`               | 287.5 | 1780.89 |    0 |         0 |
| `BenchmarkDecodeCommandMail`                    | 102.9 |  699.76 |    0 |         0 |
| `BenchmarkDecodeCommandNearLimit`               | 414.9 | 1234.14 |    0 |         0 |
| `BenchmarkDecodeCommandMalformed`               | 22.07 |  996.69 |    0 |         0 |
| `BenchmarkDecodeCommandInsufficientDescriptors` | 44.99 |  644.63 |    0 |         0 |
| `BenchmarkEncodeReplySingle`                    | 10.79 | 1111.79 |    0 |         0 |
| `BenchmarkDecodeReplySingle`                    | 17.25 |  811.62 |    0 |         0 |
| `BenchmarkEncodeReplyMultiline`                 | 42.82 | 1307.71 |    0 |         0 |
| `BenchmarkDecodeReplyMultiline`                 | 61.26 | 1012.05 |    0 |         0 |
| `BenchmarkDecodeReplyMalformed`                 | 32.59 |  889.82 |    0 |         0 |
| `BenchmarkDecodeReplyInsufficientDescriptors`   | 27.00 |  777.68 |    0 |         0 |
| `BenchmarkEncodeData`                           |  3567 | 1159.92 |    0 |         0 |
| `BenchmarkDecodeData`                           |  3538 | 1171.11 |    0 |         0 |
| `BenchmarkDecodeDataFragmented`                 | 45.53 |  461.21 |    0 |         0 |
| `BenchmarkEncodeDataFragmented`                 | 43.28 |  392.83 |    0 |         0 |
| `BenchmarkEncodeDataInsufficientCapacity`       | 1.884 |       — |    0 |         0 |
| `BenchmarkDecodeDataMalformed`                  | 5.217 | 1725.22 |    0 |         0 |
| `BenchmarkDecodeDataInsufficientCapacity`       | 1.759 | 5684.11 |    0 |         0 |
| `BenchmarkReuseCommand`                         | 110.9 |  441.93 |    0 |         0 |

Total run time: `23.772s`.
