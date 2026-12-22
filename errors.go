package smtp

import (
	"errors"
	"strconv"
)

// Sentinel errors returned by the codecs. They are package-level values and
// never constructed dynamically, so returning them does not allocate.
var (
	// ErrInvalidArgument reports a nil destination, command, or reply pointer,
	// or an invalid CommandLine value.
	ErrInvalidArgument = errors.New("smtp: invalid argument")

	// ErrIncomplete reports that the input does not yet contain a complete
	// command line or reply. Callers should append more input and retry the
	// same buffer; consumed is zero and the destination has been reset.
	ErrIncomplete = errors.New("smtp: incomplete input")

	// ErrBufferTooSmall reports that the caller's destination buffer cannot
	// hold the encoded result. Command-line and reply encoders make no partial
	// writes and can be retried with a larger buffer. Streaming DATA encoders
	// and decoders may make partial progress reported by consumed/written.
	ErrBufferTooSmall = errors.New("smtp: buffer too small")

	// ErrInvalidSyntax reports malformed wire syntax, including bad delimiters,
	// invalid line endings, invalid codes, and CR/LF injection attempts.
	ErrInvalidSyntax = errors.New("smtp: invalid syntax")

	// ErrLimitExceeded reports a violation of an RFC 5321 fixed wire limit such
	// as line, path, or mailbox length. The offending input is not consumed.
	ErrLimitExceeded = errors.New("smtp: limit exceeded")

	// ErrDescriptorExhausted reports that the caller-provided parameter or reply
	// line descriptor slice is too small. The destination is reset, no input is
	// consumed, and the operation can be retried with a larger descriptor slice.
	ErrDescriptorExhausted = errors.New("smtp: descriptor capacity exhausted")

	// ErrUnsupported reports extension semantics that are intentionally not
	// implemented by this package, such as non-ASCII SMTPUTF8 envelope or reply
	// text. Extension command words themselves are exposed as raw bytes in
	// CommandLine.Verb.
	ErrUnsupported = errors.New("smtp: unsupported")

	// ErrStartTLSUnavailable is returned by Client.StartTLS when the server did
	// not advertise STARTTLS in the latest successful EHLO reply.
	ErrStartTLSUnavailable = errors.New("smtp: STARTTLS unavailable")

	// ErrDeliveryUnknown is returned (wrapped) by Client DATA/Message methods
	// when the terminating dot was sent but the server's final reply was not
	// received. The message may or may not have been accepted; retrying can
	// create a duplicate.
	ErrDeliveryUnknown = errors.New("smtp: delivery outcome unknown")

	// ErrMessageTooLarge is returned by a server MessageHandler's data reader
	// when the decoded message exceeds ServerConfig.MaxMessageSize. The server
	// drains the remaining DATA stream and replies with 552.
	ErrMessageTooLarge = errors.New("smtp: message too large")
)

// ReplyError is an SMTP reply failure. Client methods return it when a server
// reply code is not the expected one. MessageHandler implementations may
// return it from HandleMessage to reject a message with a specific 4xx or 5xx
// reply code and text.
type ReplyError struct {
	Code int
	Text string
}

// Error returns the reply code and optional text.
func (e *ReplyError) Error() string {
	if e == nil {
		return "<nil>"
	}

	if e.Text == "" {
		return "smtp: reply " + strconv.Itoa(e.Code)
	}

	return "smtp: reply " + strconv.Itoa(e.Code) + " " + e.Text
}
