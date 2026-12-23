package smtp

const (
	dataStateLineStart uint8 = iota
	dataStateLine
	dataStateCR
	dataStateDot
	dataStateDotCR
	dataStateDone
)

// Encoder encodes SMTP commands, replies, messages, and streaming DATA into
// caller-owned buffers. The zero value is ready for use. A single Encoder is
// not safe for concurrent mutation; independent encoders may be used
// concurrently.
type Encoder struct {
	Validator

	inLine    bool
	afterCR   bool
	prefixDot bool
	done      bool
	termPos   uint8
	lineLen   int
}

// Option configures a Validator, Encoder, or Decoder created by NewValidator,
// NewEncoder, or NewDecoder.
type Option func(*codecOptions)

type codecOptions struct {
	smtpUTF8 bool
}

// WithSMTPUTF8 enables or disables RFC 6531 UTF-8 validation of envelope
// addresses and message header values. It is disabled by default (ASCII only).
func WithSMTPUTF8(enabled bool) Option {
	return func(o *codecOptions) {
		o.smtpUTF8 = enabled
	}
}

// NewEncoder returns a ready-to-use Encoder. Its zero value is also ready for
// use.
func NewEncoder(opts ...Option) *Encoder {
	var cfg codecOptions
	for _, opt := range opts {
		opt(&cfg)
	}

	return &Encoder{
		smtpUTF8: cfg.smtpUTF8,
	}
}

// writeCommandLine writes the already validated c into dst and returns the number
// of bytes written. The command word is emitted in uppercase.
func (e *Encoder) writeCommandLine(dst []byte, c *CommandLine) int {
	pos := 0
	for _, b := range c.Verb {
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}

		dst[pos] = b
		pos++
	}

	switch {
	case e.equalFold(c.Verb, "MAIL"):
		pos += copy(dst[pos:], " FROM:<")
		pos += copy(dst[pos:], c.Path)
		dst[pos] = '>'
		pos++

		for i := range c.Params {
			p := &c.Params[i]
			dst[pos] = ' '
			pos++
			pos += copy(dst[pos:], p.Key)
			if p.HasValue {
				dst[pos] = '='
				pos++
				pos += copy(dst[pos:], p.Value)
			}
		}

	case e.equalFold(c.Verb, "RCPT"):
		pos += copy(dst[pos:], " TO:<")
		pos += copy(dst[pos:], c.Path)
		dst[pos] = '>'
		pos++

		for i := range c.Params {
			p := &c.Params[i]
			dst[pos] = ' '
			pos++
			pos += copy(dst[pos:], p.Key)
			if p.HasValue {
				dst[pos] = '='
				pos++
				pos += copy(dst[pos:], p.Value)
			}
		}

	case e.equalFold(c.Verb, "DATA"), e.equalFold(c.Verb, "RSET"),
		e.equalFold(c.Verb, "QUIT"), e.equalFold(c.Verb, "STARTTLS"):

	default:
		if len(c.Argument) > 0 {
			dst[pos] = ' '
			pos++
			pos += copy(dst[pos:], c.Argument)
		}
	}

	dst[pos] = '\r'
	dst[pos+1] = '\n'

	return pos + 2
}

func (*Encoder) writeReply(dst []byte, r *Reply) int {
	pos := 0

	const digitBytes = "0123456789"

	for i := 0; i < len(r.Lines); i++ {
		dst[pos] = digitBytes[(r.Code/100)%10]
		dst[pos+1] = digitBytes[(r.Code/10)%10]
		dst[pos+2] = digitBytes[r.Code%10]
		if i < len(r.Lines)-1 {
			dst[pos+3] = '-'
		} else {
			dst[pos+3] = ' '
		}

		pos += 4
		pos += copy(dst[pos:], r.Lines[i].Text)
		dst[pos] = '\r'
		dst[pos+1] = '\n'
		pos += 2
	}

	if len(r.Lines) == 0 {
		dst[pos] = digitBytes[(r.Code/100)%10]
		dst[pos+1] = digitBytes[(r.Code/10)%10]
		dst[pos+2] = digitBytes[r.Code%10]
		dst[pos+3] = ' '
		pos += 4
		pos += copy(dst[pos:], r.Text)
		dst[pos] = '\r'
		dst[pos+1] = '\n'
		pos += 2
	}

	return pos
}

// CommandLineLength validates cmd and returns the exact encoded byte length,
// including CRLF, without writing anything. It returns ErrInvalidArgument when
// cmd is nil.
func (e *Encoder) CommandLineLength(c *CommandLine) (int, error) {
	if c == nil {
		return 0, ErrInvalidArgument
	}

	if len(c.Verb) < 4 {
		return 0, ErrInvalidSyntax
	}

	for _, x := range c.Verb {
		if x >= 0x80 {
			return 0, ErrUnsupported
		}

		if !e.isAlpha(x) {
			return 0, ErrInvalidSyntax
		}
	}

	total := len(c.Verb)

	switch {
	case e.equalFold(c.Verb, "EHLO"), e.equalFold(c.Verb, "HELO"):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateDomainBytes(c.Argument, false); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.equalFold(c.Verb, "MAIL"), e.equalFold(c.Verb, "RCPT"):
		if e.equalFold(c.Verb, "MAIL") {
			if len(c.Path) > 0 {
				if err := e.validateMailboxBytes(c.Path, e.smtpUTF8); err != nil {
					return 0, err
				}
			}

			total += len(" FROM:") + 2 + len(c.Path)
		} else {
			if len(c.Path) == 0 {
				return 0, ErrInvalidSyntax
			}

			if !e.equalFold(c.Path, "POSTMASTER") {
				if err := e.validateMailboxBytes(c.Path, e.smtpUTF8); err != nil {
					return 0, err
				}
			}

			total += len(" TO:") + 2 + len(c.Path)
		}

		for i := range c.Params {
			p := &c.Params[i]
			if len(p.Key) == 0 {
				return 0, ErrInvalidSyntax
			}

			for j, x := range p.Key {
				if x >= 0x80 {
					return 0, ErrUnsupported
				}

				if j == 0 {
					if !e.isAlnum(x) {
						return 0, ErrInvalidSyntax
					}

					continue
				}

				if !e.isAlnum(x) && x != '-' {
					return 0, ErrInvalidSyntax
				}
			}

			total += 1 + len(p.Key)

			if p.HasValue {
				if len(p.Value) == 0 {
					return 0, ErrInvalidSyntax
				}

				for _, x := range p.Value {
					if x >= 0x80 {
						return 0, ErrUnsupported
					}

					if x < 33 || x > 126 || x == '=' {
						return 0, ErrInvalidSyntax
					}
				}

				total += 1 + len(p.Value)
			}

			if total > MaxCommandLine {
				return 0, ErrLimitExceeded
			}
		}

	case e.equalFold(c.Verb, "VRFY"), e.equalFold(c.Verb, "EXPN"), e.equalFold(c.Verb, "AUTH"):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateText(c.Argument); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.equalFold(c.Verb, "BDAT"):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateBDATArgumentBytes(c.Argument); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.equalFold(c.Verb, "HELP"), e.equalFold(c.Verb, "NOOP"):
		if len(c.Argument) > 0 {
			if err := e.validateText(c.Argument); err != nil {
				return 0, err
			}

			total += 1 + len(c.Argument)
		}

	case e.equalFold(c.Verb, "DATA"), e.equalFold(c.Verb, "RSET"),
		e.equalFold(c.Verb, "QUIT"), e.equalFold(c.Verb, "STARTTLS"):
		if len(c.Argument) > 0 {
			return 0, ErrInvalidSyntax
		}

	default:
		if len(c.Argument) > 0 {
			if err := e.validateText(c.Argument); err != nil {
				return 0, err
			}

			total += 1 + len(c.Argument)
		}
	}

	if total+2 > MaxCommandLine {
		return 0, ErrLimitExceeded
	}

	return total + 2, nil
}

// ReplyLength validates reply and returns the exact encoded byte length,
// including all CRLF terminators, without writing anything. It returns
// ErrInvalidArgument when reply is nil.
func (e *Encoder) ReplyLength(r *Reply) (int, error) {
	if r == nil {
		return 0, ErrInvalidArgument
	}

	if !e.validCode(r.Code) {
		return 0, ErrInvalidSyntax
	}

	if len(r.Lines) == 0 {
		if err := e.validateReplyTextBytes(r.Text); err != nil {
			return 0, err
		}

		if len(r.Text)+6 > MaxReplyLine {
			return 0, ErrLimitExceeded
		}

		return len(r.Text) + 6, nil
	}

	total := 0
	for i := range r.Lines {
		text := r.Lines[i].Text
		if err := e.validateReplyTextBytes(text); err != nil {
			return 0, err
		}

		if len(text)+6 > MaxReplyLine {
			return 0, ErrLimitExceeded
		}

		total += len(text) + 6
	}

	return total, nil
}

// MessageLength validates m and returns the exact encoded message byte
// length, including canonical CRLF line endings, without writing anything. It
// returns ErrInvalidArgument when m is nil.
func (e *Encoder) MessageLength(m *Message) (int, error) {
	if err := e.ValidateMessage(m); err != nil {
		return 0, err
	}

	total := 2
	if m.From != "" {
		total += len("From: ") + len(m.From) + 2
	}

	if len(m.Recipients) > 0 {
		total += len("To: ") + 2
		for i, recipient := range m.Recipients {
			if i > 0 {
				total += 2
			}

			total += len(recipient)
		}
	}

	if m.Subject != "" {
		total += len("Subject: ") + len(m.Subject) + 2
	}

	for i := range m.Headers {
		h := &m.Headers[i]
		total += len(h.Name) + 2 + len(h.Value) + 2
	}

	bodyLen := 0
	for pos := 0; pos < len(m.Body); {
		lineEnd, next := e.nextBodyLine(m.Body, pos)
		bodyLen += lineEnd - pos + 2
		pos = next
	}

	return total + bodyLen, nil
}

// EncodeCommandLine encodes cmd into dst, including the terminating CRLF. It
// returns the exact number of bytes written.
//
// The command is fully validated before writing. On ErrInvalidSyntax,
// ErrLimitExceeded, ErrUnsupported, or ErrInvalidArgument dst is untouched and
// written is zero. On ErrBufferTooSmall dst is untouched and written is zero;
// retry with a larger destination buffer. Command words are emitted in
// uppercase.
func (e *Encoder) EncodeCommandLine(dst []byte, cmd *CommandLine) (int, error) {
	n, err := e.CommandLineLength(cmd)
	if err != nil {
		return 0, err
	}

	if n > len(dst) {
		return 0, ErrBufferTooSmall
	}

	written := e.writeCommandLine(dst[:n], cmd)
	return written, nil
}

// EncodeReply encodes reply into dst, including all CRLF terminators, and
// returns the exact number of bytes written.
//
// The reply is fully validated before writing. On ErrInvalidSyntax,
// ErrLimitExceeded, ErrUnsupported, or ErrInvalidArgument dst is untouched and
// written is zero. On ErrBufferTooSmall dst is untouched and written is zero;
// retry with a larger destination buffer.
func (e *Encoder) EncodeReply(dst []byte, reply *Reply) (int, error) {
	n, err := e.ReplyLength(reply)
	if err != nil {
		return 0, err
	}

	if n > len(dst) {
		return 0, ErrBufferTooSmall
	}

	written := e.writeReply(dst[:n], reply)
	return written, nil
}

// EncodeMessage writes the complete message content into dst using canonical
// CRLF line endings and returns the number of bytes written. Headers derived
// from From, Recipients, and Subject are emitted first, followed by Headers, a
// blank line, and the normalized Body.
//
// The message is validated and its exact encoded length is checked before any
// bytes are written. On ErrInvalidSyntax or ErrInvalidArgument dst is
// untouched. On ErrBufferTooSmall dst is untouched and the caller can retry
// with a larger buffer; use MessageLength to determine the required size.
func (e *Encoder) EncodeMessage(dst []byte, m *Message) (int, error) {
	n, err := e.MessageLength(m)
	if err != nil {
		return 0, err
	}

	if n > len(dst) {
		return 0, ErrBufferTooSmall
	}

	out := dst[:0]
	if m.From != "" {
		out = append(out, "From: "...)
		out = append(out, m.From...)
		out = append(out, '\r', '\n')
	}

	if len(m.Recipients) > 0 {
		out = append(out, "To: "...)
		for i, recipient := range m.Recipients {
			if i > 0 {
				out = append(out, ',', ' ')
			}

			out = append(out, recipient...)
		}

		out = append(out, '\r', '\n')
	}

	if m.Subject != "" {
		out = append(out, "Subject: "...)
		out = append(out, m.Subject...)
		out = append(out, '\r', '\n')
	}

	for i := range m.Headers {
		h := &m.Headers[i]
		out = append(out, h.Name...)
		out = append(out, ':', ' ')
		out = append(out, h.Value...)
		out = append(out, '\r', '\n')
	}

	out = append(out, '\r', '\n')

	for pos := 0; pos < len(m.Body); {
		lineEnd, next := e.nextBodyLine(m.Body, pos)
		out = append(out, m.Body[pos:lineEnd]...)
		out = append(out, '\r', '\n')
		pos = next
	}

	return len(out), nil
}

// EncodeData encodes up to len(src) bytes of message content into dst and, when
// final is true and all content is consumed, appends the ".\r\n" terminator.
// It returns the number of source bytes consumed, the number of destination
// bytes written, and an error, in that order.
//
// Source bytes are consumed once and never retained; written output is valid
// immediately. On success with final false, all supplied source bytes have
// been consumed. On success with final true, all supplied source bytes have
// been consumed and the DATA terminator has been fully emitted. If dst fills
// before all input or the terminator can be written, EncodeData returns
// ErrBufferTooSmall together with the exact consumed and written counts. The
// caller may call EncodeData again with remaining slices and the same final
// flag to continue. Any non-empty destination can make progress; a zero-length
// destination may return zero progress until space is supplied.
//
// After the terminator has been emitted, further EncodeData calls return
// ErrDataComplete without consuming input until Reset is called.
//
// On ErrInvalidSyntax or ErrLimitExceeded, consumed identifies the valid
// processed prefix and written bytes are the output produced before the
// offending input byte; the stream is invalid and the caller should discard it
// and call Reset. The offending byte is not consumed.
func (e *Encoder) EncodeData(dst, src []byte, final bool) (int, int, error) {
	consumed, written := 0, 0

	if e == nil {
		return 0, 0, ErrInvalidArgument
	}

	if e.done {
		return 0, 0, ErrDataComplete
	}

	for consumed < len(src) {
		x := src[consumed]

		if e.prefixDot {
			if x != '.' {
				return consumed, written, ErrInvalidSyntax
			}

			if written >= len(dst) {
				return consumed, written, ErrBufferTooSmall
			}

			dst[written] = '.'
			written++
			consumed++
			e.prefixDot = false
			e.inLine = true
			e.lineLen++
			continue
		}

		if e.afterCR {
			if x != '\n' {
				return consumed, written, ErrInvalidSyntax
			}

			if written >= len(dst) {
				return consumed, written, ErrBufferTooSmall
			}

			dst[written] = '\n'
			written++
			consumed++
			e.afterCR = false
			e.inLine = false
			e.lineLen = 0
			continue
		}

		if !e.inLine {
			if x == '.' {
				if e.lineLen >= MaxDataLine-2 {
					return consumed, written, ErrLimitExceeded
				}

				if len(dst)-written >= 2 {
					copy(dst[written:], "..")
					written += 2
					consumed++
					e.inLine = true
					e.lineLen++
					continue
				}

				if written >= len(dst) {
					return consumed, written, ErrBufferTooSmall
				}

				dst[written] = '.'
				written++
				e.prefixDot = true
				return consumed, written, ErrBufferTooSmall
			}

			if x == '\r' {
				if written >= len(dst) {
					return consumed, written, ErrBufferTooSmall
				}

				dst[written] = '\r'
				written++
				consumed++
				e.afterCR = true
				continue
			}

			if x == '\n' {
				return consumed, written, ErrInvalidSyntax
			}

			if e.lineLen >= MaxDataLine-2 {
				return consumed, written, ErrLimitExceeded
			}

			if written >= len(dst) {
				return consumed, written, ErrBufferTooSmall
			}

			dst[written] = x
			written++
			consumed++
			e.inLine = true
			e.lineLen++
			continue
		}

		if x == '\r' {
			if written >= len(dst) {
				return consumed, written, ErrBufferTooSmall
			}

			dst[written] = '\r'
			written++
			consumed++
			e.afterCR = true
			continue
		}

		if x == '\n' {
			return consumed, written, ErrInvalidSyntax
		}

		if e.lineLen >= MaxDataLine-2 {
			return consumed, written, ErrLimitExceeded
		}

		if written >= len(dst) {
			return consumed, written, ErrBufferTooSmall
		}

		dst[written] = x
		written++
		consumed++
		e.lineLen++
	}

	if !final {
		return consumed, written, nil
	}

	if e.afterCR || e.inLine || e.prefixDot {
		return consumed, written, ErrInvalidSyntax
	}

	for e.termPos < 3 {
		if written >= len(dst) {
			return consumed, written, ErrBufferTooSmall
		}

		switch e.termPos {
		case 0:
			dst[written] = '.'
		case 1:
			dst[written] = '\r'
		case 2:
			dst[written] = '\n'
		}

		written++
		e.termPos++
	}

	e.done = true
	return consumed, written, nil
}

// Reset prepares e for a new message and clears incremental DATA and
// completion state without changing the SMTPUTF8 setting.
func (e *Encoder) Reset() {
	*e = Encoder{smtpUTF8: e.smtpUTF8}
}
