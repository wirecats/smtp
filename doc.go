// Package smtp implements the RFC 5321 SMTP wire syntax as transport-independent,
// caller-owned codecs.
//
// Codec operations live on the Encoder and Decoder context types. They perform
// no heap allocations after package initialization when all variable-size
// storage is supplied by the caller. All returned byte slices are views into
// caller-provided input unless documented otherwise. A single mutable codec
// object is not safe for concurrent use, but independent objects are.
//
// Parsing is deliberately separate from session policy: Decoder.DecodeCommandLine
// and Decoder.DecodeReply validate wire syntax only and never decide whether an
// address or command is acceptable to an application.
//
// Client and Server provide lightweight, reusable SMTP sessions over a
// caller-supplied net.Conn/net.Listener. The server supports RFC 5321
// sequencing, PIPELINING with batched replies, SIZE/SIZE parameter limits,
// STARTTLS with a configured TLSConfig, AUTH PLAIN/LOGIN with an
// Authenticator, CHUNKING/BDAT, 8BITMIME, SMTPUTF8, DSN parameter
// validation, per-session/transaction/DATA/drain deadlines and connection
// limits. The client supports capability discovery (Capabilities/Supports),
// STARTTLS, AUTH PLAIN/LOGIN, DATA/BDAT streaming, pipelined transaction
// sending, and automatic pre-DATA RSET recovery.
//
// Non-ASCII envelope paths and message headers are rejected by default
// (ErrUnsupported); enable RFC 6531 validation with WithSMTPUTF8(true) on
// NewEncoder/NewDecoder. 8-bit message content requires 8BITMIME negotiation.
// MIME/RFC 5322 parsing, DNS, delivery queues, DKIM, SPF, and persistence are
// intentionally out of scope.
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
