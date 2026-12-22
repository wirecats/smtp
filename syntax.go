package smtp

import (
	"bytes"
	"unicode/utf8"
)

// syntax holds the shared, stateless SMTP grammar and ASCII comparison rules
// used by both Encoder and Decoder.
type syntax struct{}

// equalFold compares b with an uppercase ASCII literal, ignoring ASCII case.
func (*syntax) equalFold(b []byte, upper string) bool {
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

func (*syntax) validateHeaderName(name string) error {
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

func (*syntax) validateHeaderValue(value string, allowUTF8 bool) error {
	if allowUTF8 && !utf8.ValidString(value) {
		return ErrInvalidSyntax
	}

	for i := 0; i < len(value); i++ {
		b := value[i]
		if b == '\r' || b == '\n' || b == 0x7f {
			return ErrInvalidSyntax
		}

		if b < 0x20 && b != '\t' {
			return ErrInvalidSyntax
		}

		if b >= 0x80 && !allowUTF8 {
			return ErrUnsupported
		}
	}

	return nil
}

func (*syntax) isAlpha(b byte) bool {
	return (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func (*syntax) isDigit(b byte) bool {
	return b >= '0' && b <= '9'
}

func (*syntax) isHexDigit(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func (s *syntax) isAlnum(b byte) bool {
	return s.isAlpha(b) || s.isDigit(b)
}

func (s *syntax) isAtext(b byte) bool {
	if s.isAlnum(b) {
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
func (*syntax) validateText(b []byte) error {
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

func (*syntax) validCode(code int) bool {
	if code < 200 || code > 599 {
		return false
	}

	if (code/10)%10 > 5 {
		return false
	}

	return true
}

func (*syntax) validateReplyTextBytes(b []byte) error {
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

func (s *syntax) validateIPv4LiteralBytes(inner []byte) error {
	parts := 0
	for pos := 0; pos < len(inner); {
		start := pos
		value := 0

		for pos < len(inner) && inner[pos] != '.' {
			x := inner[pos]
			if x >= 0x80 {
				return ErrUnsupported
			}

			if !s.isDigit(x) {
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

func (s *syntax) validateIPv6AddressBytes(v []byte) error {
	if len(v) == 0 {
		return ErrInvalidSyntax
	}

	for _, x := range v {
		if x >= 0x80 {
			return ErrUnsupported
		}

		if !s.isHexDigit(x) && x != ':' && x != '.' {
			return ErrInvalidSyntax
		}
	}

	var (
		groups     = 0
		compressed = false
	)

	i := 0
	if v[0] == ':' {
		if len(v) < 2 || v[1] != ':' {
			return ErrInvalidSyntax
		}

		compressed = true
		i = 2
		if i == len(v) {
			return nil
		}
	}

	for i < len(v) {
		start := i
		for i < len(v) && v[i] != ':' {
			i++
		}

		token := v[start:i]
		if len(token) == 0 {
			return ErrInvalidSyntax
		}

		if bytes.IndexByte(token, '.') >= 0 {
			if i != len(v) {
				return ErrInvalidSyntax
			}

			if err := s.validateIPv4LiteralBytes(token); err != nil {
				return err
			}

			groups += 2
		} else {
			if len(token) > 4 {
				return ErrInvalidSyntax
			}

			groups++
		}

		if groups > 8 {
			return ErrInvalidSyntax
		}

		if i == len(v) {
			break
		}

		if i+1 < len(v) && v[i+1] == ':' {
			if compressed {
				return ErrInvalidSyntax
			}

			compressed = true
			i += 2
			if i == len(v) {
				break
			}

			continue
		}

		i++
		if i == len(v) {
			return ErrInvalidSyntax
		}
	}

	if compressed {
		if groups >= 8 {
			return ErrInvalidSyntax
		}

		return nil
	}

	if groups != 8 {
		return ErrInvalidSyntax
	}

	return nil
}

func (s *syntax) validateAddressLiteralBytes(inner []byte) error {
	if len(inner) == 0 {
		return ErrInvalidSyntax
	}

	if len(inner) >= 5 && s.equalFold(inner[:5], "IPV6:") {
		return s.validateIPv6AddressBytes(inner[5:])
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

	if colon < 0 {
		return s.validateIPv4LiteralBytes(inner)
	}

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

		if !s.isAlnum(x) {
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

// validateDomainBytes validates an RFC 5321 Domain or address-literal.
func (s *syntax) validateDomainBytes(d []byte, allowUTF8 bool) error {
	if len(d) == 0 {
		return ErrInvalidSyntax
	}

	if len(d) > MaxDomain {
		return ErrLimitExceeded
	}

	if allowUTF8 && !utf8.Valid(d) {
		return ErrInvalidSyntax
	}

	if d[0] == '[' {
		if d[len(d)-1] != ']' {
			return ErrInvalidSyntax
		}

		return s.validateAddressLiteralBytes(d[1 : len(d)-1])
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
				if !allowUTF8 {
					return ErrUnsupported
				}

				continue
			}

			if x == '-' {
				if j == 0 || j == len(label)-1 {
					return ErrInvalidSyntax
				}

				continue
			}

			if !s.isAlnum(x) {
				return ErrInvalidSyntax
			}
		}

		labelStart = i + 1
	}

	return nil
}

// validateMailboxBytes validates an RFC 5321 Mailbox without surrounding angle
// brackets.
func (s *syntax) validateMailboxBytes(mb []byte, allowUTF8 bool) error {
	if len(mb) == 0 {
		return ErrInvalidSyntax
	}

	if len(mb)+2 > MaxPathLength {
		return ErrLimitExceeded
	}

	if allowUTF8 && !utf8.Valid(mb) {
		return ErrInvalidSyntax
	}

	at := bytes.LastIndexByte(mb, '@')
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
					if !allowUTF8 {
						return ErrUnsupported
					}

					continue
				}

				if x < 0x20 || x > 0x7e {
					return ErrInvalidSyntax
				}

				continue
			}

			if x >= 0x80 {
				if !allowUTF8 {
					return ErrUnsupported
				}

				continue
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
					if !allowUTF8 {
						return ErrUnsupported
					}

					pos++
					continue
				}

				if !s.isAtext(x) {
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

	return s.validateDomainBytes(domain, allowUTF8)
}

func (s *syntax) validateBDATArgumentBytes(arg []byte) error {
	pos := 0
	digits := 0

	for pos < len(arg) && s.isDigit(arg[pos]) {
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
	if len(arg)-pos != 4 || !s.equalFold(arg[pos:], "LAST") {
		return ErrInvalidSyntax
	}

	return nil
}

// nextBodyLine returns the end of the current logical body line starting at pos
// and the start of the next line. CR, LF, and CRLF all terminate a line.
func (*syntax) nextBodyLine(body []byte, pos int) (lineEnd, next int) {
	i := pos
	for i < len(body) && body[i] != '\r' && body[i] != '\n' {
		i++
	}

	if i == len(body) {
		return i, i
	}

	next = i + 1
	if body[i] == '\r' && next < len(body) && body[next] == '\n' {
		next++
	}

	return i, next
}
