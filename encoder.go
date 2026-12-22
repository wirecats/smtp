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
	syntax

	inLine    bool
	afterCR   bool
	prefixDot bool
	done      bool
	termPos   uint8
	lineLen   int
	smtpUTF8  bool
}

// Option configures an Encoder or Decoder created by NewEncoder or NewDecoder.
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

// writeCommand writes the already validated c into dst and returns the number
// of bytes written. The command word is emitted in uppercase.
func (e *Encoder) writeCommand(dst []byte, c *Command) int {
	pos := 0
	for _, b := range c.Command {
		if b >= 'a' && b <= 'z' {
			b -= 'a' - 'A'
		}

		dst[pos] = b
		pos++
	}

	switch {
	case e.equalFold(c.Command, "MAIL"):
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

	case e.equalFold(c.Command, "RCPT"):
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

	case e.equalFold(c.Command, "DATA"), e.equalFold(c.Command, "RSET"),
		e.equalFold(c.Command, "QUIT"), e.equalFold(c.Command, "STARTTLS"):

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

// ValidateHeaderName reports whether name is a valid RFC 5322 header field name.
func (e *Encoder) ValidateHeaderName(name string) error {
	return e.validateHeaderName(name)
}

// ValidateHeaderValue reports whether value is safe as a message header or envelope value.
// With SMTPUTF8 disabled, non-ASCII bytes are rejected with ErrUnsupported;
// with SMTPUTF8 enabled, valid UTF-8 is accepted.
func (e *Encoder) ValidateHeaderValue(value string) error {
	return e.validateHeaderValue(value, e.smtpUTF8)
}

// ValidateDomain reports whether domain is a valid RFC 5321 Domain or
// address-literal. It returns ErrInvalidSyntax, ErrLimitExceeded, or
// ErrUnsupported on failure.
func (e *Encoder) ValidateDomain(domain string) error {
	return e.validateDomainBytes([]byte(domain), e.smtpUTF8)
}

// ValidateMailbox reports whether mailbox is a valid RFC 5321 Mailbox without
// surrounding angle brackets. Source routes (A-d-l ":" Mailbox) are rejected
// with ErrInvalidSyntax. It returns ErrInvalidSyntax, ErrLimitExceeded, or
// ErrUnsupported on failure.
func (e *Encoder) ValidateMailbox(mailbox string) error {
	return e.validateMailboxBytes([]byte(mailbox), e.smtpUTF8)
}

// ValidateAddressLiteral reports whether literal is a valid RFC 5321
// address-literal including its surrounding square brackets.
func (e *Encoder) ValidateAddressLiteral(literal string) error {
	if len(literal) < 2 || literal[0] != '[' || literal[len(literal)-1] != ']' {
		return ErrInvalidSyntax
	}

	return e.validateAddressLiteralBytes([]byte(literal[1 : len(literal)-1]))
}

// ValidateCommandArgument reports whether argument is safe printable ASCII
// text for an SMTP command argument. It rejects non-ASCII bytes, CR/LF,
// control characters (except tab), and a leading space.
func (e *Encoder) ValidateCommandArgument(argument string) error {
	return e.validateText([]byte(argument))
}

// ValidateReplyText reports whether text is valid SMTP reply text. It rejects
// non-ASCII bytes, CR/LF, and control characters (except tab).
func (e *Encoder) ValidateReplyText(text string) error {
	return e.validateReplyTextBytes([]byte(text))
}

// ValidateBDATArgument reports whether argument is a valid BDAT argument:
// a 1-20 digit chunk size, optionally followed by a space and LAST
// (case-insensitive).
func (e *Encoder) ValidateBDATArgument(argument string) error {
	return e.validateBDATArgumentBytes([]byte(argument))
}

// ValidateReplyCode reports whether code is a valid 2xx-5xx SMTP reply code.
func (e *Encoder) ValidateReplyCode(code int) error {
	if !e.validCode(code) {
		return ErrInvalidSyntax
	}

	return nil
}

// ValidateMessage validates the message envelope fields, subject, headers, and
// encoded physical line lengths. From (unless empty for the null reverse path)
// and every recipient must be valid RFC 5321 mailboxes; invalid paths return
// ErrInvalidSyntax/ErrLimitExceeded/ErrUnsupported before any SMTP transaction
// begins. CR/LF injection and invalid header names return ErrInvalidSyntax, and
// any encoded header or normalized body line exceeding MaxDataLine-2 octets
// (998, excluding CRLF) returns ErrLimitExceeded. Header folding and MIME
// encoding are not performed; callers must keep each header or body line within
// the limit or encode/fold values themselves.
func (e *Encoder) ValidateMessage(m *Message) error {
	if m == nil {
		return ErrInvalidArgument
	}

	maxLine := MaxDataLine - 2

	if err := e.ValidateHeaderValue(m.From); err != nil {
		return err
	}

	if m.From != "" {
		if err := e.validateMailboxBytes([]byte(m.From), e.smtpUTF8); err != nil {
			return err
		}
	}

	if m.From != "" && len("From: ")+len(m.From) > maxLine {
		return ErrLimitExceeded
	}

	for _, recipient := range m.Recipients {
		if err := e.ValidateHeaderValue(recipient); err != nil {
			return err
		}

		if err := e.validateMailboxBytes([]byte(recipient), e.smtpUTF8); err != nil {
			return err
		}
	}

	if len(m.Recipients) > 0 {
		lineLen := len("To: ")
		for i, recipient := range m.Recipients {
			if i > 0 {
				lineLen += 2
			}

			lineLen += len(recipient)
		}

		if lineLen > maxLine {
			return ErrLimitExceeded
		}
	}

	if err := e.ValidateHeaderValue(m.Subject); err != nil {
		return err
	}

	if m.Subject != "" && len("Subject: ")+len(m.Subject) > maxLine {
		return ErrLimitExceeded
	}

	for i := range m.Headers {
		h := &m.Headers[i]
		if err := e.ValidateHeaderName(h.Name); err != nil {
			return err
		}

		if err := e.ValidateHeaderValue(h.Value); err != nil {
			return err
		}

		if len(h.Name)+2+len(h.Value) > maxLine {
			return ErrLimitExceeded
		}
	}

	for pos := 0; pos < len(m.Body); {
		lineEnd, next := e.nextBodyLine(m.Body, pos)
		if lineEnd-pos > maxLine {
			return ErrLimitExceeded
		}

		pos = next
	}

	return nil
}

// encodeSimpleReply encodes a single-line reply from a string without creating
// a byte slice copy of text.
func (e *Encoder) encodeSimpleReply(dst []byte, code int, text string) (int, error) {
	if !e.validCode(code) {
		return 0, ErrInvalidSyntax
	}

	for i := 0; i < len(text); i++ {
		x := text[i]
		if x >= 0x80 {
			return 0, ErrUnsupported
		}

		if x == '\r' || x == '\n' {
			return 0, ErrInvalidSyntax
		}

		if x == '\t' {
			continue
		}

		if x < 0x20 || x == 0x7f {
			return 0, ErrInvalidSyntax
		}
	}

	n := len(text) + 6
	if n > MaxReplyLine {
		return 0, ErrLimitExceeded
	}

	if len(dst) < n {
		return 0, ErrBufferTooSmall
	}

	const digitBytes = "0123456789"

	dst[0] = digitBytes[(code/100)%10]
	dst[1] = digitBytes[(code/10)%10]
	dst[2] = digitBytes[code%10]
	dst[3] = ' '
	copy(dst[4:], text)
	dst[4+len(text)] = '\r'
	dst[5+len(text)] = '\n'
	return n, nil
}

// CommandLength validates cmd and returns the exact encoded byte length,
// including CRLF, without writing anything. It returns ErrInvalidArgument when
// cmd is nil.
func (e *Encoder) CommandLength(c *Command) (int, error) {
	if c == nil {
		return 0, ErrInvalidArgument
	}

	if len(c.Command) < 4 {
		return 0, ErrInvalidSyntax
	}

	for _, x := range c.Command {
		if x >= 0x80 {
			return 0, ErrUnsupported
		}

		if !e.isAlpha(x) {
			return 0, ErrInvalidSyntax
		}
	}

	total := len(c.Command)

	switch {
	case e.equalFold(c.Command, "EHLO"), e.equalFold(c.Command, "HELO"):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateDomainBytes(c.Argument, false); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.equalFold(c.Command, "MAIL"), e.equalFold(c.Command, "RCPT"):
		if e.equalFold(c.Command, "MAIL") {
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

	case e.equalFold(c.Command, "VRFY"), e.equalFold(c.Command, "EXPN"), e.equalFold(c.Command, "AUTH"):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateText(c.Argument); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.equalFold(c.Command, "BDAT"):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateBDATArgumentBytes(c.Argument); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.equalFold(c.Command, "HELP"), e.equalFold(c.Command, "NOOP"):
		if len(c.Argument) > 0 {
			if err := e.validateText(c.Argument); err != nil {
				return 0, err
			}

			total += 1 + len(c.Argument)
		}

	case e.equalFold(c.Command, "DATA"), e.equalFold(c.Command, "RSET"),
		e.equalFold(c.Command, "QUIT"), e.equalFold(c.Command, "STARTTLS"):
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

// EncodeCommand encodes cmd into dst, including the terminating CRLF. It
// returns the exact number of bytes written.
//
// The command is fully validated before writing. On ErrInvalidSyntax,
// ErrLimitExceeded, ErrUnsupported, or ErrInvalidArgument dst is untouched and
// written is zero. On ErrBufferTooSmall dst is untouched and written is zero;
// retry with a larger destination buffer. Command words are emitted in
// uppercase.
func (e *Encoder) EncodeCommand(dst []byte, cmd *Command) (int, error) {
	n, err := e.CommandLength(cmd)
	if err != nil {
		return 0, err
	}

	if n > len(dst) {
		return 0, ErrBufferTooSmall
	}

	written := e.writeCommand(dst[:n], cmd)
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
//
// Source bytes are consumed once and never retained; written output is valid
// immediately. If dst fills before all input or the terminator can be written,
// EncodeData returns ErrBufferTooSmall together with the exact consumed and
// written counts. The caller may call EncodeData again with remaining slices and
// the same final flag to continue. Any non-empty destination can make progress;
// a zero-length destination may return zero progress until space is supplied.
// The done result is true once the terminator has been fully written; further
// calls return done without consuming input.
//
// On ErrInvalidSyntax or ErrLimitExceeded, consumed identifies the valid
// processed prefix and written bytes are the output produced before the
// offending input byte; the stream is invalid and the caller should discard it
// and call Reset. The offending byte is not consumed.
func (e *Encoder) EncodeData(dst, src []byte, final bool) (consumed, written int, done bool, err error) {
	if e == nil {
		return 0, 0, false, ErrInvalidArgument
	}

	if e.done {
		return 0, 0, true, nil
	}

	for consumed < len(src) {
		x := src[consumed]

		if e.prefixDot {
			if x != '.' {
				return consumed, written, false, ErrInvalidSyntax
			}

			if written >= len(dst) {
				return consumed, written, false, ErrBufferTooSmall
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
				return consumed, written, false, ErrInvalidSyntax
			}

			if written >= len(dst) {
				return consumed, written, false, ErrBufferTooSmall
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
					return consumed, written, false, ErrLimitExceeded
				}

				if len(dst)-written >= 2 {
					dst[written] = '.'
					dst[written+1] = '.'
					written += 2
					consumed++
					e.inLine = true
					e.lineLen++
					continue
				}

				if written >= len(dst) {
					return consumed, written, false, ErrBufferTooSmall
				}

				dst[written] = '.'
				written++
				e.prefixDot = true
				return consumed, written, false, ErrBufferTooSmall
			}

			if x == '\r' {
				if written >= len(dst) {
					return consumed, written, false, ErrBufferTooSmall
				}

				dst[written] = '\r'
				written++
				consumed++
				e.afterCR = true
				continue
			}

			if x == '\n' {
				return consumed, written, false, ErrInvalidSyntax
			}

			if e.lineLen >= MaxDataLine-2 {
				return consumed, written, false, ErrLimitExceeded
			}

			if written >= len(dst) {
				return consumed, written, false, ErrBufferTooSmall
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
				return consumed, written, false, ErrBufferTooSmall
			}

			dst[written] = '\r'
			written++
			consumed++
			e.afterCR = true
			continue
		}

		if x == '\n' {
			return consumed, written, false, ErrInvalidSyntax
		}

		if e.lineLen >= MaxDataLine-2 {
			return consumed, written, false, ErrLimitExceeded
		}

		if written >= len(dst) {
			return consumed, written, false, ErrBufferTooSmall
		}

		dst[written] = x
		written++
		consumed++
		e.lineLen++
	}

	if !final {
		return consumed, written, false, nil
	}

	if e.afterCR || e.inLine || e.prefixDot {
		return consumed, written, false, ErrInvalidSyntax
	}

	for e.termPos < 3 {
		if written >= len(dst) {
			return consumed, written, false, ErrBufferTooSmall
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
	return consumed, written, true, nil
}

// Reset prepares e for a new message and clears incremental DATA state
// without changing the SMTPUTF8 setting.
func (e *Encoder) Reset() {
	*e = Encoder{smtpUTF8: e.smtpUTF8}
}
