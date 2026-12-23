package smtp

import "errors"

// Sentinel errors returned by the codecs. They are package-level values and
// never constructed dynamically, so returning them does not allocate.
var (
	// ErrInvalidArgument reports a nil destination or DTO pointer, a nil codec
	// receiver on DATA operations, or an invalid CommandLine value.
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

	// ErrDataComplete reports that EncodeData was called after the DATA
	// terminator was fully emitted. Call Reset before encoding another stream.
	ErrDataComplete = errors.New("smtp: data encoding already complete")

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

	// ErrUnsupported reports non-ASCII content without SMTPUTF8 validation
	// enabled or unsupported UTF-8 content such as non-ASCII reply text.
	// Extension command words themselves are exposed as raw bytes in
	// CommandLine.Verb.
	ErrUnsupported = errors.New("smtp: unsupported")
)
