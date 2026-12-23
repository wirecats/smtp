# smtp

Transport-independent RFC 5321 SMTP wire syntax for Go 1.27+, with
caller-owned memory and zero-allocation `Encoder`/`Decoder` codecs.

Module path: `github.com/wirecats/smtp` (neutral placeholder; package is at the
module root).

## Breaking change: Client and Server removed

`wirecats/smtp` is now a standalone SMTP wire codec. The high-level `Client` and
`Server` session implementations were removed because connection management,
pooling, buffering, concurrency, deadlines, TLS, authentication, and MTA
semantics belong in a session library such as `wirecats/post`.

The following public APIs and examples were removed:

- `Client`, `ClientConfig`, `Capability`, `NewClient`
- `Server`, `ServerConfig`, `NewServer`, `Envelope`, `MessageHandler`,
  `HandlerFunc`, `Authenticator`, `AuthenticatorFunc`
- `ReplyError`, `ErrStartTLSUnavailable`, `ErrDeliveryUnknown`,
  `ErrMessageTooLarge`
- `example/client` and `example/server`

The codec API and DTOs remain: `Encoder`, `Decoder`, `Validator`, `Option`,
`WithSMTPUTF8`, `NewEncoder`, `NewDecoder`, `NewValidator`, `CommandLine`,
`Parameter`, `Reply`, `ReplyLine`, `Message`, `Header`, the `Command*`
variables, the `Max*` constants, and the codec sentinel errors.

## Installation

```sh
go get github.com/wirecats/smtp@latest
```

## Quick start: Encoder, Decoder, and Validator

`Encoder` and `Decoder` are the codec contexts, and `Validator` is the
validation context. Their zero values are ready for use; `NewEncoder()`,
`NewDecoder()`, and `NewValidator()` are optional constructors returning
ready-to-use pointers. `NewEncoder(WithSMTPUTF8(true))` /
`NewDecoder(WithSMTPUTF8(true))` / `NewValidator(WithSMTPUTF8(true))` enable
RFC 6531 UTF-8 validation for envelope paths and message header values
(disabled by default; ASCII only, non-ASCII returns `ErrUnsupported`).

One-shot command/reply/message methods keep no incremental state between calls
(only the codec configuration such as `WithSMTPUTF8`), while `EncodeData` /
`DecodeData` use the object's incremental DATA state. `EncodeData` returns
`(consumed, written, err)`; after the DATA terminator is emitted, further
calls return `ErrDataComplete` until `Reset()`. `DecodeData` returns
`(consumed, written, done, err)` because the decoder discovers the terminator
in incoming wire data. DTO types (`CommandLine`, `Parameter`, `Reply`,
`ReplyLine`, `Message`, `Header`) are plain data structs without methods.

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
including CRLF; `MaxCommandLine` is only the RFC upper bound.
`EncodeCommandLine` validates everything before writing, so on error `dst` is
untouched. The same pattern applies to replies (`ReplyLength` then
`EncodeReply`) and messages (`MessageLength` then `EncodeMessage`).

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
ESMTP parameters; if it is too small, `DecodeCommandLine` returns
`ErrDescriptorExhausted` without consuming input. For stream-oriented callers,
append bytes to your own buffer and retry on `ErrIncomplete` (`consumed` is
zero).

### Replies

```go
var reply smtp.Reply
lines := make([]smtp.ReplyLine, 16)
replySrc := []byte("250-first\r\n250 2.0.0 OK\r\n")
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

### Validate without encoding

Use a `Validator` when an application needs SMTP wire syntax checks without
producing encoded bytes:

```go
validator := smtp.NewValidator()
if err := validator.ValidateMailbox(mailbox); err != nil {
    return err
}

if err := validator.ValidateMessage(msg); err != nil {
    return err
}

utf8Validator := smtp.NewValidator(smtp.WithSMTPUTF8(true))
if err := utf8Validator.ValidateDomain(domain); err != nil {
    return err
}
```

The zero value `var validator smtp.Validator` is ready for ASCII validation.
A `Validator` is stateless after configuration, safe for concurrent use, and
performs no allocations. The same validation methods are promoted on `Encoder`
and remain available as `enc.ValidateMailbox(...)`, `enc.ValidateMessage(...)`,
and so on; validation does not disturb incremental DATA state.

### Streaming DATA

```go
enc := smtp.NewEncoder()
dst := make([]byte, 4096)
consumed, written, err := enc.EncodeData(dst, []byte("hello\r\n"), true)
// Results are in order: consumed bytes, written bytes, error.
// Dot-stuffing is applied and the terminating ".\r\n" is appended for final=true.
// On ErrBufferTooSmall, use consumed/written to report partial progress and
// retry with the remaining source and the same final flag.
// After success with final=true, further calls return ErrDataComplete until Reset().
```

`DecodeData` is the inverse incremental state machine:

```go
dec := smtp.NewDecoder()
consumed, written, done, err := dec.DecodeData(outChunk, wireChunk)
```

It returns `consumed`, `written`, `done`, and `err` in that order. It
dot-unstuffs DATA, detects the terminating `.\r\n` line, and returns `done`
without consuming bytes after the terminator. Both streaming codecs keep state
inside the `Encoder`/`Decoder`; call `Reset()` after finishing or after an error
before starting a new DATA stream. Zero values are ready to use, so
`NewEncoder()` / `NewDecoder()` are optional; pass `WithSMTPUTF8(true)` to
enable RFC 6531 UTF-8 validation for envelope paths and message headers.

| Method                                                                                 | Purpose                                                               |
|----------------------------------------------------------------------------------------|-----------------------------------------------------------------------|
| `(*Encoder).CommandLineLength(*CommandLine) (int, error)`                              | Exact encoded command length including CRLF.                          |
| `(*Encoder).EncodeCommandLine(dst, *CommandLine) (int, error)`                         | Encode a command line; validates before writing, no partial writes.   |
| `(*Encoder).ReplyLength(*Reply) (int, error)`                                          | Exact encoded reply length including CRLF.                            |
| `(*Encoder).EncodeReply(dst, *Reply) (int, error)`                                     | Encode a single or multiline reply; no partial writes.                |
| `(*Encoder).MessageLength(*Message) (int, error)`                                      | Exact encoded message length including normalized CRLF.               |
| `(*Encoder).EncodeMessage(dst, *Message) (int, error)`                                 | Encode a message into caller-owned dst; no partial writes.            |
| `(*Validator).ValidateMessage(*Message) error`                                         | Validate message envelope/subject/headers.                            |
| `(*Validator).ValidateHeaderName(string) error`                                        | Validate an RFC 5322 header name.                                     |
| `(*Validator).ValidateHeaderValue(string) error`                                       | Validate a header/envelope value against CR/LF injection.             |
| `(*Validator).ValidateDomain(string) error`                                            | Validate an RFC 5321 domain or address-literal.                       |
| `(*Validator).ValidateAddressLiteral(string) error`                                    | Validate an RFC 5321 address-literal with surrounding `[...]`.        |
| `(*Validator).ValidateMailbox(string) error`                                           | Validate an RFC 5321 mailbox without surrounding angle brackets.      |
| `(*Validator).ValidateCommandArgument(string) error`                                   | Validate printable ASCII command argument text.                       |
| `(*Validator).ValidateReplyText(string) error`                                         | Validate printable ASCII SMTP reply text.                             |
| `(*Validator).ValidateBDATArgument(string) error`                                      | Validate a `BDAT` chunk-size argument (with optional `LAST`).         |
| `(*Validator).ValidateReplyCode(int) error`                                            | Validate a 2xx-5xx SMTP reply code.                                   |
| `(*Encoder).EncodeData(dst, src, final) (int, int, error)`                            | Incremental DATA encode; returns `consumed, written, err`.             |
| `(*Decoder).DecodeCommandLine(src, *CommandLine, []Parameter) (int, error)`            | Decode one command line; `len(params)` bounds parameter descriptors.  |
| `(*Decoder).DecodeReply(src, *Reply, []ReplyLine) (int, error)`                        | Decode one reply; `len(lines)` bounds physical lines.                 |
| `(*Decoder).DecodeData(dst, src) (int, int, bool, error)`                              | Incremental DATA decode; returns `consumed, written, done, err`.       |
| `(*Encoder).Reset()`, `(*Decoder).Reset()`                                             | Reset incremental DATA state without allocation.                      |

## Supported wire syntax

The codec implements:

- RFC 5321 command and reply syntax, including multiline replies, bare
  three-digit reply lines, null reverse paths (`MAIL FROM:<>`), quoted
  local-parts, address literals, and ESMTP parameters (RFC 5321 sections 3,
  4.1, and 4.2).
- RFC 5321 DATA transparency and termination: leading dots are doubled on
  encode, the first dot of a non-terminating line is removed on decode, a lone
  `.CRLF` terminates DATA, and bytes after the terminator remain unconsumed
  (RFC 5321 sections 2.3.8, 4.5.2, and 4.5.3.1.6).
- RFC 5321 fixed wire limits: command/reply lines (512 octets including CRLF),
  DATA text lines (1000 octets including CRLF), paths (256 octets), local-parts
  (64 octets), and domains (255 octets) (RFC 5321 section 4.5.3.1).
- Extension wire syntax currently exposed by the codec: `BDAT` command grammar
  (`BDAT SP 1*DIGIT [SP LAST] CRLF`) from RFC 3030 section 2; generic ESMTP
  parameter syntax used by DSN parameters `NOTIFY`, `ORCPT`, `RET`, and `ENVID`
  from RFC 3461 sections 4.1-4.4; and optional RFC 6531 UTF-8 validation for
  envelope paths and message header values via `WithSMTPUTF8`, with the
  `SMTPUTF8` MAIL parameter accepted as a valueless ESMTP parameter (RFC 6531
  sections 3.1, 3.3, and 3.4).

`CommandLine` fields are `Verb []byte`, `Argument`, `Path`, and `Params`.
`Verb` is the command word bytes (for example `[]byte("MAIL")`). On decode it is
a view into `src` with the original case preserved. Encoding validates that the
command word is alphabetic and emits it in uppercase. Recognized command words
are exported as `[]byte` slices ready for `CommandLine.Verb`:
`CommandEHLO`, `CommandHELO`, `CommandMAIL`, `CommandRCPT`, `CommandDATA`,
`CommandRSET`, `CommandNOOP`, `CommandQUIT`, `CommandVRFY`, `CommandEXPN`,
`CommandHELP`, `CommandSTARTTLS`, `CommandAUTH`, `CommandBDAT`. Treat them as
read-only convention variables: codec parsing compares against ASCII string
literals, so mutating them does not affect codec recognition.

Parsing is deliberately separate from session policy. The codecs validate wire
syntax only: extension negotiation, advertisement, transaction sequencing, and
delivery semantics are outside the codec's scope. Network connections, TLS,
session state, connection pooling, deadlines, goroutines, MIME/RFC 5322 parsing,
DNS, delivery queues, DKIM, SPF, and persistence are also out of scope.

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

func (*Validator) ValidateMessage(m *Message) error
func (*Encoder) MessageLength(m *Message) (int, error)
func (*Encoder) EncodeMessage(dst []byte, m *Message) (int, error)
```

`Message` is a convenience structure for a simple plaintext message.
`ValidateMessage`, `ValidateHeaderName`, and `ValidateHeaderValue` reject
CR/LF injection and invalid header names with `ErrInvalidSyntax`.
`MessageLength` returns the exact encoded size including canonical CRLF line
endings; the caller sizes a buffer with it:

```go
enc := smtp.NewEncoder()
size, err := enc.MessageLength(msg)
dst := make([]byte, size)
written, err := enc.EncodeMessage(dst, msg)
```

`EncodeMessage` validates before writing, returns `ErrBufferTooSmall` without
partial writes when `dst` is too small, emits `From`, `To`, and `Subject`
headers followed by `Headers`, normalizes body line endings to canonical CRLF,
and rejects CR/LF injection with `ErrInvalidSyntax`. `ValidateMessage` validates
`From` (unless empty for the null reverse path) and every recipient as RFC 5321
mailboxes; it rejects any encoded header line or normalized body line longer
than 998 octets (excluding CRLF) with `ErrLimitExceeded`. Header folding and
MIME encoding are not performed, so callers must pre-fold/encode long values
(including long `To` recipient lists). Non-ASCII header values require
`WithSMTPUTF8(true)` on the Encoder. The codec still treats mail data as opaque
bytes and does not parse MIME or RFC 5322 messages.

## Ownership and lifetime

| Data                                   | Lifetime                                                                    |
|----------------------------------------|-----------------------------------------------------------------------------|
| `CommandLine.Verb`, `Argument`, `Path` | Aliases `src`; valid while `src` is unchanged.                              |
| `Parameter.Key`, `Parameter.Value`     | Aliases `src`; stored in caller's `params` slice.                           |
| `ReplyLine.Text`                       | Aliases `src`; stored in caller's `lines` slice.                            |
| `Message` input fields                 | Caller-owned; copied into `dst` only by `EncodeMessage`.                    |
| `EncodeMessage` destination            | Caller-owned `[]byte` sized with `MessageLength`; no hidden allocation.     |
| `Encoder` / `Decoder`                  | DTO fields/views plus scalar DATA state; `Reset` reuses without allocation. |

`DecodeCommandLine` and `DecodeReply` reset the destination and clear all supplied
descriptor entries before decoding and on error. The codec never retains
caller input buffers between operations (except views documented above) and
never allocates internal buffers on codec or validation operations. Callers own
all input, output, and descriptor storage.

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
(`250\r\n`) as empty reply text (RFC 5321 section 4.2); longer lines still
require a space or hyphen delimiter. `DecodeData` implements RFC 5321 section
4.5.2 transparency: `..` unstuffs to `.`, a single leading `.` followed by text
is removed (`.x` -> `x`), a lone `.CRLF` line terminates DATA, and bare LF
remains invalid.

## Zero-allocation guarantees

After package initialization, codec and validation operations perform no heap
allocations when all variable-size storage is supplied by the caller
(destination buffers, parameter descriptors, reply line descriptors, and DTO
slices). This applies to success and error paths, including malformed input,
incomplete input, insufficient destination capacity, descriptor exhaustion,
fragmented DATA, and `Reset`. Returned sentinel errors are package-level values
and do not allocate when returned.

Allocation coverage lives in `alloc_test.go` and `audit_test.go`. It checks
`EncodeCommandLine`, `DecodeCommandLine`, `EncodeReply`, `DecodeReply`,
`EncodeMessage`, fragmented and error-path `EncodeData`/`DecodeData`, all
`Validator.Validate*` methods, and `Reset`, plus decoded-view aliasing.

## Errors

| Error                    | Meaning / recovery                                                                                                                |
|--------------------------|-----------------------------------------------------------------------------------------------------------------------------------|
| `ErrInvalidArgument`     | Nil encoder/decoder receiver, nil destination, or invalid `CommandLine`/`Reply`/`Message` value.                                  |
| `ErrIncomplete`          | Need more input; consumed=0, destination reset; append and retry.                                                                 |
| `ErrBufferTooSmall`      | Destination too small; command/reply/message encoders make no partial writes. DATA reports partial `consumed`/`written` and is resumable. |
| `ErrDataComplete`        | `EncodeData` called after the DATA terminator was emitted; call `Reset` before encoding another stream.                             |
| `ErrInvalidSyntax`       | Malformed syntax, delimiter, code, line ending, or injection.                                                                     |
| `ErrLimitExceeded`       | RFC 5321 fixed limit exceeded.                                                                                                    |
| `ErrDescriptorExhausted` | `params`/`lines` slice too small; retry with more descriptors.                                                                    |
| `ErrUnsupported`         | Non-ASCII content without UTF-8 support, or unsupported UTF-8 content such as non-ASCII reply text.                               |

## Verification

Tested with `go1.27.0`, `linux/amd64`, AMD Ryzen 7 9800X3D:

- `go test ./...`, `go test -race ./...`, `go vet ./...`, and `make lint` with
  `golangci-lint` v2.16.0 — pass (`0 issues`).
- Codec allocation tests: exactly **0 allocs** for encode/decode/reset,
  fragmented, malformed, insufficient-capacity, and descriptor-exhaustion paths.
- All 20 codec benchmarks: **0 B/op, 0 allocs/op**.
- RFC-derived protocol regression tests in `rfc_test.go` verify literal wire
  fixtures for RFC 5321, RFC 3030, RFC 3461, and RFC 6531, with links to the
  relevant RFC sections.
- Fuzzing (2s each in this run): `FuzzDecodeCommandLine`, `FuzzDecodeReply`,
  `FuzzDecodeData`, `FuzzCommandRoundTrip`, `FuzzReplyRoundTrip`, and
  `FuzzDataRoundTrip` pass.

### Reproduce checks and benchmarks

```sh
go test ./...
go test -race ./...
go vet ./...
make lint
go test -run '^(TestZeroAllocations|TestAudit)' -count=1 . -v
go test -run '^$' -bench . -benchmem .
go test -run '^$' -fuzz '^FuzzDecodeCommandLine$' -fuzztime=30s .
```

Run the other `Fuzz*` targets the same way. The allocation tests and benchmarks
only measure codec operations and do not depend on network transport or session
behavior.

### Benchmark results

Command: `go test -run '^$' -bench . -benchmem .`
(2026-12-23, `go1.27.0`, `linux/amd64`, AMD Ryzen 7 9800X3D, `GOMAXPROCS=16`).
`Input` is the byte count reported through `SetBytes`; throughput is `MB/s`.
`BenchmarkEncodeDataInsufficientCapacity` does not call `SetBytes` (input is a
7-byte `hello\r\n` message), so throughput is not reported.

| Benchmark                                              | Input (B) | ns/op | MB/s | B/op | allocs/op |
|--------------------------------------------------------|----------:|------:|-----:|-----:|----------:|
| `BenchmarkEncodeCommandLineMail`                       | 72        | 59.14 | 1217.40 | 0 | 0 |
| `BenchmarkEncodeCommandLineNearLimit`                  | 512       | 319.5 | 1602.26 | 0 | 0 |
| `BenchmarkDecodeCommandLineMail`                       | 72        | 111.5 | 645.88 | 0 | 0 |
| `BenchmarkDecodeCommandLineNearLimit`                  | 512       | 435.6 | 1175.34 | 0 | 0 |
| `BenchmarkDecodeCommandLineMalformed`                  | 22        | 25.49 | 862.98 | 0 | 0 |
| `BenchmarkDecodeCommandLineInsufficientDescriptors`    | 29        | 52.73 | 549.93 | 0 | 0 |
| `BenchmarkEncodeReplySingle`                           | 14        | 10.72 | 1305.91 | 0 | 0 |
| `BenchmarkDecodeReplySingle`                           | 14        | 18.34 | 763.20 | 0 | 0 |
| `BenchmarkEncodeReplyMultiline`                        | 62        | 42.36 | 1463.50 | 0 | 0 |
| `BenchmarkDecodeReplyMultiline`                        | 62        | 69.25 | 895.34 | 0 | 0 |
| `BenchmarkDecodeReplyMalformed`                        | 29        | 35.15 | 825.04 | 0 | 0 |
| `BenchmarkDecodeReplyInsufficientDescriptors`          | 21        | 29.20 | 719.22 | 0 | 0 |
| `BenchmarkEncodeData`                                  | 4138      | 3988  | 1037.68 | 0 | 0 |
| `BenchmarkDecodeData`                                  | 4143      | 3378  | 1226.34 | 0 | 0 |
| `BenchmarkDecodeDataFragmented`                        | 21        | 48.28 | 434.99 | 0 | 0 |
| `BenchmarkEncodeDataFragmented`                        | 17        | 47.10 | 360.90 | 0 | 0 |
| `BenchmarkEncodeDataInsufficientCapacity`              | 7         | 2.053 | — | 0 | 0 |
| `BenchmarkDecodeDataMalformed`                         | 9         | 5.133 | 1753.21 | 0 | 0 |
| `BenchmarkDecodeDataInsufficientCapacity`              | 10        | 1.641 | 6093.24 | 0 | 0 |
| `BenchmarkReuseCommand`                                | 49        | 113.0 | 433.67 | 0 | 0 |

Compared with the previous codec baseline, all 20 codec benchmarks still report
**0 B/op, 0 allocs/op**; ns/op and throughput are within normal run-to-run
variance (for example, `BenchmarkEncodeData` 3988 ns/op vs. 4005 ns/op and
`BenchmarkDecodeData` 3378 ns/op vs. 3303 ns/op). The removed client/server and
message-assembly benchmarks were session/transport benchmarks outside the
codec's scope.
