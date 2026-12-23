// Package smtp implements the RFC 5321 SMTP wire syntax as transport-independent,
// caller-owned codecs.
//
// Codec operations live on the Encoder and Decoder context types. Validation
// operations live on the Validator context type and are also promoted on
// Encoder. They perform no heap allocations after package initialization when
// all variable-size storage is supplied by the caller. All returned byte slices
// are views into caller-provided input unless documented otherwise. A single
// mutable codec object is not safe for concurrent use, but independent objects
// are; Validator values are stateless after configuration and safe for
// concurrent use.
//
// The codec encodes, decodes, and validates SMTP command lines (RFC 5321
// sections 3 and 4.1), replies including multiline replies (RFC 5321 section
// 4.2), and dot-stuffed DATA streams including the terminating dot (RFC 5321
// section 4.5.2). Wire-level limits from RFC 5321 section 4.5.3.1 are enforced.
// Extension wire syntax currently supported includes BDAT commands (RFC 3030
// section 2), ESMTP parameter syntax used by DSN (RFC 3461 sections 4.1-4.4),
// and optional RFC 6531 UTF-8 validation for envelope paths and message header
// values via WithSMTPUTF8.
//
// Parsing is deliberately separate from session policy: Decoder.DecodeCommandLine
// and Decoder.DecodeReply validate wire syntax only and never decide whether an
// address or command is acceptable to an application. Extension negotiation,
// advertisement, transaction sequencing, and delivery semantics are outside
// the codec's scope. Network connections, TLS, session state, connection
// pooling, deadlines, goroutine management, MIME/RFC 5322 parsing, DNS,
// delivery queues, DKIM, SPF, and persistence are also intentionally out of
// scope.
//
// Non-ASCII envelope paths and message header values are rejected by default
// (ErrUnsupported); enable RFC 6531 validation with WithSMTPUTF8(true) on
// NewEncoder/NewDecoder.
package smtp

const (
	// MaxCommandLine is the RFC 5321 maximum command line length in octets,
	// including the terminating CRLF. Extension commands use the same limit.
	MaxCommandLine = 512

	// MaxReplyLine is the RFC 5321 maximum reply line length in octets,
	// including the terminating CRLF.
	MaxReplyLine = 512

	// MaxDataLine is the RFC 5321 maximum message text line length in octets,
	// including the terminating CRLF but excluding a transparency-added dot.
	MaxDataLine = 1000

	// MaxPathLength is the RFC 5321 maximum reverse-path or forward-path
	// length in octets, including the surrounding angle brackets.
	MaxPathLength = 256

	// MaxLocalPart is the RFC 5321 maximum local-part length in octets.
	MaxLocalPart = 64

	// MaxDomain is the RFC 5321 maximum domain length in octets.
	MaxDomain = 255
)
