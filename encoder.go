package smtp

import "slices"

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
	inLine    bool
	afterCR   bool
	prefixDot bool
	done      bool
	termPos   uint8
	lineLen   int
}

// NewEncoder returns a ready-to-use Encoder. Its zero value is also ready for
// use.
func NewEncoder() *Encoder {
	return &Encoder{}
}

// lowerEq compares b with an uppercase ASCII literal, ignoring ASCII case.
func (*Encoder) lowerEq(b []byte, upper string) bool {
	if len(b) != len(upper) {
		return false
	}

	for i := range b {
		x := b[i]
		if x >= 'a' && x <= 'z' {
			x -= 'a' - 'A'
		}

		if x != upper[i] {
			return false
		}
	}

	return true
}

// commandIs compares a command word with an uppercase command literal.
func (*Encoder) commandIs(b, upper []byte) bool {
	if len(b) != len(upper) {
		return false
	}

	for i := range b {
		x := b[i]
		if x >= 'a' && x <= 'z' {
			x -= 'a' - 'A'
		}

		if x != upper[i] {
			return false
		}
	}

	return true
}

func (*Encoder) isAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func (*Encoder) isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func (e *Encoder) isAlnum(b byte) bool {
	return e.isAlpha(b) || e.isDigit(b)
}

func (e *Encoder) isAtext(b byte) bool {
	if e.isAlnum(b) {
		return true
	}

	switch b {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '/', '=', '?',
		'^', '_', '`', '{', '|', '}', '~':
		return true
	}

	return false
}

// validateText validates printable ASCII text used in command arguments.
func (*Encoder) validateText(b []byte) error {
	for i, x := range b {
		if x >= 0x80 {
			return ErrUnsupported
		}

		if x == '\r' || x == '\n' {
			return ErrInvalidSyntax
		}

		if i == 0 && x == ' ' {
			return ErrInvalidSyntax
		}

		if x == '\t' {
			continue
		}

		if x < 0x20 || x == 0x7f {
			return ErrInvalidSyntax
		}
	}

	return nil
}

func (*Encoder) validCode(code int) bool {
	if code < 200 || code > 599 {
		return false
	}

	if (code/10)%10 > 5 {
		return false
	}

	return true
}

func (*Encoder) validateReplyTextBytes(b []byte) error {
	for _, x := range b {
		if x >= 0x80 {
			return ErrUnsupported
		}

		if x == '\r' || x == '\n' {
			return ErrInvalidSyntax
		}

		if x == '\t' {
			continue
		}

		if x < 0x20 || x == 0x7f {
			return ErrInvalidSyntax
		}
	}

	return nil
}

func (e *Encoder) validateAddressLiteralBytes(inner []byte) error {
	if len(inner) == 0 {
		return ErrInvalidSyntax
	}

	if len(inner) >= 5 && e.lowerEq(inner[:5], "IPV6:") {
		v := inner[5:]
		if len(v) == 0 {
			return ErrInvalidSyntax
		}

		hasColon := false
		for _, x := range v {
			if x >= 0x80 {
				return ErrUnsupported
			}

			switch {
			case x >= '0' && x <= '9',
				x >= 'a' && x <= 'f',
				x >= 'A' && x <= 'F',
				x == '.',
				x == ':':
				if x == ':' {
					hasColon = true
				}
			default:
				return ErrInvalidSyntax
			}
		}

		if !hasColon {
			return ErrInvalidSyntax
		}

		return nil
	}

	colon := -1
	for i, x := range inner {
		if x >= 0x80 {
			return ErrUnsupported
		}

		if x == ':' {
			colon = i
			break
		}
	}

	if colon >= 0 {
		tag := inner[:colon]
		if len(tag) == 0 {
			return ErrInvalidSyntax
		}

		if len(tag) > 63 {
			return ErrLimitExceeded
		}

		for i, x := range tag {
			if x == '-' {
				if i == 0 || i == len(tag)-1 {
					return ErrInvalidSyntax
				}

				continue
			}

			if !e.isAlnum(x) {
				return ErrInvalidSyntax
			}
		}

		content := inner[colon+1:]
		if len(content) == 0 {
			return ErrInvalidSyntax
		}

		for _, x := range content {
			if x >= 0x80 {
				return ErrUnsupported
			}

			if x < 33 || x > 126 || x == '[' || x == '\\' || x == ']' {
				return ErrInvalidSyntax
			}
		}

		return nil
	}

	parts := 0
	for pos := 0; pos < len(inner); {
		start := pos
		value := 0

		for pos < len(inner) && inner[pos] != '.' {
			x := inner[pos]
			if x >= 0x80 {
				return ErrUnsupported
			}

			if !e.isDigit(x) {
				return ErrInvalidSyntax
			}

			if pos-start >= 3 {
				return ErrInvalidSyntax
			}

			value = value*10 + int(x-'0')
			if value > 255 {
				return ErrInvalidSyntax
			}

			pos++
		}

		if pos == start {
			return ErrInvalidSyntax
		}

		parts++
		if parts > 4 {
			return ErrInvalidSyntax
		}

		if pos == len(inner) {
			break
		}

		pos++
		if pos == len(inner) {
			return ErrInvalidSyntax
		}
	}

	if parts != 4 {
		return ErrInvalidSyntax
	}

	return nil
}

// validateDomainBytes validates an RFC 5321 Domain or address-literal.
func (e *Encoder) validateDomainBytes(d []byte) error {
	if len(d) == 0 {
		return ErrInvalidSyntax
	}

	if len(d) > MaxDomain {
		return ErrLimitExceeded
	}

	if d[0] == '[' {
		if d[len(d)-1] != ']' {
			return ErrInvalidSyntax
		}

		return e.validateAddressLiteralBytes(d[1 : len(d)-1])
	}

	labelStart := 0
	for i := 0; i <= len(d); i++ {
		if i != len(d) && d[i] != '.' {
			continue
		}

		label := d[labelStart:i]
		if len(label) == 0 {
			return ErrInvalidSyntax
		}

		if len(label) > 63 {
			return ErrLimitExceeded
		}

		for j, x := range label {
			if x >= 0x80 {
				return ErrUnsupported
			}

			if x == '-' {
				if j == 0 || j == len(label)-1 {
					return ErrInvalidSyntax
				}

				continue
			}

			if !e.isAlnum(x) {
				return ErrInvalidSyntax
			}
		}

		labelStart = i + 1
	}

	return nil
}

// validateMailboxBytes validates an RFC 5321 Mailbox without surrounding angle
// brackets.
func (e *Encoder) validateMailboxBytes(mb []byte) error {
	if len(mb) == 0 {
		return ErrInvalidSyntax
	}

	if len(mb)+2 > MaxPathLength {
		return ErrLimitExceeded
	}

	at := -1
	for i, m := range slices.Backward(mb) {
		if m == '@' {
			at = i
			break
		}
	}

	if at <= 0 || at == len(mb)-1 {
		return ErrInvalidSyntax
	}

	local := mb[:at]
	domain := mb[at+1:]

	if len(local) > MaxLocalPart {
		return ErrLimitExceeded
	}

	if len(domain) > MaxDomain {
		return ErrLimitExceeded
	}

	if local[0] == '"' {
		if len(local) < 2 || local[len(local)-1] != '"' {
			return ErrInvalidSyntax
		}

		for i := 1; i < len(local)-1; i++ {
			x := local[i]
			if x == '\\' {
				i++
				if i >= len(local)-1 {
					return ErrInvalidSyntax
				}

				x = local[i]
				if x >= 0x80 {
					return ErrUnsupported
				}

				if x < 0x20 || x > 0x7e {
					return ErrInvalidSyntax
				}

				continue
			}

			if x >= 0x80 {
				return ErrUnsupported
			}

			if x < 0x20 || x == 0x7f || x == '"' {
				return ErrInvalidSyntax
			}
		}
	} else {
		for pos := 0; pos < len(local); {
			start := pos
			for pos < len(local) && local[pos] != '.' {
				x := local[pos]
				if x >= 0x80 {
					return ErrUnsupported
				}

				if !e.isAtext(x) {
					return ErrInvalidSyntax
				}

				pos++
			}

			if pos == start {
				return ErrInvalidSyntax
			}

			if pos == len(local) {
				break
			}

			pos++
			if pos == len(local) {
				return ErrInvalidSyntax
			}
		}
	}

	return e.validateDomainBytes(domain)
}

func (e *Encoder) validateBDATArgumentBytes(arg []byte) error {
	pos := 0
	digits := 0

	for pos < len(arg) && e.isDigit(arg[pos]) {
		pos++
		digits++
	}

	if digits == 0 || digits > 20 {
		return ErrInvalidSyntax
	}

	if pos == len(arg) {
		return nil
	}

	if arg[pos] != ' ' {
		return ErrInvalidSyntax
	}

	pos++
	if len(arg)-pos != 4 || !e.lowerEq(arg[pos:], "LAST") {
		return ErrInvalidSyntax
	}

	return nil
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
	case e.commandIs(c.Command, MAIL[:]):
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

	case e.commandIs(c.Command, RCPT[:]):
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

	case e.commandIs(c.Command, DATA[:]), e.commandIs(c.Command, RSET[:]),
		e.commandIs(c.Command, QUIT[:]), e.commandIs(c.Command, STARTTLS[:]):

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
func (*Encoder) ValidateHeaderName(name string) error {
	if name == "" {
		return ErrInvalidSyntax
	}

	for i := 0; i < len(name); i++ {
		b := name[i]
		if b < 33 || b > 126 || b == ':' {
			return ErrInvalidSyntax
		}
	}

	return nil
}

// ValidateHeaderValue reports whether value is safe as a message header or envelope value.
func (*Encoder) ValidateHeaderValue(value string) error {
	for i := 0; i < len(value); i++ {
		b := value[i]
		if b == '\r' || b == '\n' || b == 0x7f {
			return ErrInvalidSyntax
		}

		if b < 0x20 && b != '\t' {
			return ErrInvalidSyntax
		}
	}

	return nil
}

// ValidateDomain reports whether domain is a valid RFC 5321 Domain or
// address-literal. It returns ErrInvalidSyntax, ErrLimitExceeded, or
// ErrUnsupported on failure.
func (e *Encoder) ValidateDomain(domain string) error {
	return e.validateDomainBytes([]byte(domain))
}

// ValidateMailbox reports whether mailbox is a valid RFC 5321 Mailbox without
// surrounding angle brackets. It returns ErrInvalidSyntax, ErrLimitExceeded, or
// ErrUnsupported on failure.
func (e *Encoder) ValidateMailbox(mailbox string) error {
	return e.validateMailboxBytes([]byte(mailbox))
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

// ValidateMessage validates the message envelope fields, subject, and headers.
// It rejects CR/LF injection and invalid header names with ErrInvalidSyntax.
func (e *Encoder) ValidateMessage(m *Message) error {
	if m == nil {
		return ErrInvalidArgument
	}

	if err := e.ValidateHeaderValue(m.From); err != nil {
		return err
	}

	for _, recipient := range m.Recipients {
		if err := e.ValidateHeaderValue(recipient); err != nil {
			return err
		}
	}

	if err := e.ValidateHeaderValue(m.Subject); err != nil {
		return err
	}

	for i := range m.Headers {
		h := &m.Headers[i]
		if err := e.ValidateHeaderName(h.Name); err != nil {
			return err
		}

		if err := e.ValidateHeaderValue(h.Value); err != nil {
			return err
		}
	}

	return nil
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
	case e.commandIs(c.Command, EHLO[:]), e.commandIs(c.Command, HELO[:]):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateDomainBytes(c.Argument); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.commandIs(c.Command, MAIL[:]), e.commandIs(c.Command, RCPT[:]):
		if e.commandIs(c.Command, MAIL[:]) {
			if len(c.Path) > 0 {
				if err := e.validateMailboxBytes(c.Path); err != nil {
					return 0, err
				}
			}

			total += len(" FROM:") + 2 + len(c.Path)
		} else {
			if len(c.Path) == 0 {
				return 0, ErrInvalidSyntax
			}

			if err := e.validateMailboxBytes(c.Path); err != nil {
				return 0, err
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

	case e.commandIs(c.Command, VRFY[:]), e.commandIs(c.Command, EXPN[:]), e.commandIs(c.Command, AUTH[:]):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateText(c.Argument); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.commandIs(c.Command, BDAT[:]):
		if len(c.Argument) == 0 {
			return 0, ErrInvalidSyntax
		}

		if err := e.validateBDATArgumentBytes(c.Argument); err != nil {
			return 0, err
		}

		total += 1 + len(c.Argument)

	case e.commandIs(c.Command, HELP[:]), e.commandIs(c.Command, NOOP[:]):
		if len(c.Argument) > 0 {
			if err := e.validateText(c.Argument); err != nil {
				return 0, err
			}

			total += 1 + len(c.Argument)
		}

	case e.commandIs(c.Command, DATA[:]), e.commandIs(c.Command, RSET[:]),
		e.commandIs(c.Command, QUIT[:]), e.commandIs(c.Command, STARTTLS[:]):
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
	bodyWrote := false
	endsCRLF := false
	for i := 0; i < len(m.Body); i++ {
		b := m.Body[i]
		switch b {
		case '\r':
			if i+1 < len(m.Body) && m.Body[i+1] == '\n' {
				i++
			}

			bodyLen += 2
			bodyWrote = true
			endsCRLF = true
		case '\n':
			bodyLen += 2
			bodyWrote = true
			endsCRLF = true
		default:
			bodyLen++
			bodyWrote = true
			endsCRLF = false
		}
	}

	if bodyWrote && !endsCRLF {
		bodyLen += 2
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

	bodyWrote := false
	endsCRLF := false
	for i := 0; i < len(m.Body); i++ {
		b := m.Body[i]
		switch b {
		case '\r':
			if i+1 < len(m.Body) && m.Body[i+1] == '\n' {
				i++
			}

			out = append(out, '\r', '\n')
			bodyWrote = true
			endsCRLF = true
		case '\n':
			out = append(out, '\r', '\n')
			bodyWrote = true
			endsCRLF = true
		default:
			out = append(out, b)
			bodyWrote = true
			endsCRLF = false
		}
	}

	if bodyWrote && !endsCRLF {
		out = append(out, '\r', '\n')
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

// Reset prepares e for a new message and clears all state.
func (e *Encoder) Reset() {
	*e = Encoder{}
}
