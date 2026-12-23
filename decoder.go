package smtp

import "bytes"

// Decoder decodes SMTP commands, replies, and streaming DATA from
// caller-owned buffers. The zero value is ready for use. A single Decoder is
// not safe for concurrent mutation; independent decoders may be used
// concurrently.
type Decoder struct {
	syntax

	smtpUTF8 bool
	state    uint8
	lineLen  int
}

// NewDecoder returns a ready-to-use Decoder. Its zero value is also ready for
// use.
func NewDecoder(opts ...Option) *Decoder {
	var cfg codecOptions
	for _, opt := range opts {
		opt(&cfg)
	}

	return &Decoder{smtpUTF8: cfg.smtpUTF8}
}

// parseParams parses space-separated ESMTP parameters into the supplied
// descriptor slice and assigns the result to c.Params.
func (d *Decoder) parseParams(cmd *CommandLine, rest []byte, params []Parameter) error {
	n := 0
	pos := 0

	for {
		start := pos
		for pos < len(rest) && rest[pos] != ' ' {
			pos++
		}

		token := rest[start:pos]
		if len(token) == 0 {
			clear(params[:n])

			return ErrInvalidSyntax
		}

		key, value, hasValue := bytes.Cut(token, []byte("="))
		if hasValue && len(value) == 0 {
			clear(params[:n])

			return ErrInvalidSyntax
		}

		if len(key) == 0 {
			clear(params[:n])

			return ErrInvalidSyntax
		}

		for i, x := range key {
			if x >= 0x80 {
				clear(params[:n])

				return ErrUnsupported
			}

			if i == 0 {
				if !d.isAlnum(x) {
					clear(params[:n])

					return ErrInvalidSyntax
				}

				continue
			}

			if !d.isAlnum(x) && x != '-' {
				clear(params[:n])

				return ErrInvalidSyntax
			}
		}

		if hasValue {
			for _, x := range value {
				if x >= 0x80 {
					clear(params[:n])

					return ErrUnsupported
				}

				if x < 33 || x > 126 || x == '=' {
					clear(params[:n])

					return ErrInvalidSyntax
				}
			}
		}

		if n >= len(params) {
			clear(params[:n])

			return ErrDescriptorExhausted
		}

		params[n] = Parameter{Key: key, Value: value, HasValue: hasValue}
		n++

		if pos == len(rest) {
			break
		}

		pos++
		if pos == len(rest) {
			clear(params[:n])

			return ErrInvalidSyntax
		}
	}

	cmd.Params = params[:n]

	return nil
}

// parseEnvelope parses "FROM:<path> [params]" or "TO:<path> [params]" into c.
func (d *Decoder) parseEnvelope(cmd *CommandLine, arg []byte, prefix string, allowNull, allowPostmaster bool, params []Parameter) error {
	if len(arg) < len(prefix) || !d.equalFold(arg[:len(prefix)], prefix) {
		return ErrInvalidSyntax
	}

	rest := arg[len(prefix):]
	if len(rest) == 0 || rest[0] != '<' {
		return ErrInvalidSyntax
	}

	inQuote := false
	escaped := false
	inLiteral := false
	closeIdx := -1

	for i := 1; i < len(rest); i++ {
		x := rest[i]
		if inQuote {
			if escaped {
				escaped = false
				continue
			}

			if x == '\\' {
				escaped = true
				continue
			}

			if x == '"' {
				inQuote = false
			}

			continue
		}

		if inLiteral {
			if x == ']' {
				inLiteral = false
			}

			continue
		}

		switch x {
		case '"':
			inQuote = true
		case '[':
			inLiteral = true
		case '>':
			closeIdx = i
		}

		if closeIdx >= 0 {
			break
		}
	}

	if closeIdx < 0 {
		return ErrInvalidSyntax
	}

	inner := rest[1:closeIdx]
	if len(inner) == 0 {
		if !allowNull {
			return ErrInvalidSyntax
		}
	} else if !allowPostmaster || !d.equalFold(inner, "POSTMASTER") {
		if err := d.validateMailboxBytes(inner, d.smtpUTF8); err != nil {
			return err
		}
	}

	cmd.Path = inner

	after := rest[closeIdx+1:]
	if len(after) == 0 {
		cmd.Params = nil
		return nil
	}

	if after[0] != ' ' || len(after) == 1 {
		return ErrInvalidSyntax
	}

	return d.parseParams(cmd, after[1:], params)
}

// Reset prepares d for a new message and clears all state.
func (d *Decoder) Reset() {
	d.state = dataStateLineStart
	d.lineLen = 0
}

// DecodeData consumes wire DATA content from src, writing unstuffed message bytes
// to dst. It returns the number of source bytes consumed, the number of
// destination bytes written, whether the terminating ".\r\n" line has been
// consumed, and an error, in that order. The done result is true when the
// terminating ".\r\n" line has been consumed; bytes after the terminator
// remain in src and are never consumed.
//
// On ErrBufferTooSmall, partial progress reported by consumed and written is
// valid and the caller may retry with remaining slices. Consumed can include a
// pending transparency dot whose output needs more dst space. Any non-empty
// destination can make progress; a zero-length destination may return zero
// progress until space is supplied.
//
// On ErrInvalidSyntax or ErrLimitExceeded, output written before the error is
// the decoded prefix of the stream before the offending input byte, the
// offending byte is not consumed, and the stream must be discarded after
// Reset.
func (d *Decoder) DecodeData(dst, src []byte) (int, int, bool, error) {
	consumed, written := 0, 0

	if d == nil {
		return 0, 0, false, ErrInvalidArgument
	}

	if d.state == dataStateDone {
		return 0, 0, true, nil
	}

	for consumed < len(src) {
		x := src[consumed]

		switch d.state {
		case dataStateLineStart:
			switch x {
			case '.':
				consumed++
				d.state = dataStateDot

			case '\r':
				if written >= len(dst) {
					return consumed, written, false, ErrBufferTooSmall
				}

				dst[written] = '\r'
				written++
				consumed++
				d.state = dataStateCR

			case '\n':
				return consumed, written, false, ErrInvalidSyntax

			default:
				if d.lineLen >= MaxDataLine-2 {
					return consumed, written, false, ErrLimitExceeded
				}

				if written >= len(dst) {
					return consumed, written, false, ErrBufferTooSmall
				}

				dst[written] = x
				written++
				consumed++
				d.lineLen++
				d.state = dataStateLine
			}

		case dataStateLine:
			switch x {
			case '\r':
				if written >= len(dst) {
					return consumed, written, false, ErrBufferTooSmall
				}

				dst[written] = '\r'
				written++
				consumed++
				d.state = dataStateCR

			case '\n':
				return consumed, written, false, ErrInvalidSyntax

			default:
				if d.lineLen >= MaxDataLine-2 {
					return consumed, written, false, ErrLimitExceeded
				}

				if written >= len(dst) {
					return consumed, written, false, ErrBufferTooSmall
				}

				dst[written] = x
				written++
				consumed++
				d.lineLen++
			}

		case dataStateCR:
			if x != '\n' {
				return consumed, written, false, ErrInvalidSyntax
			}

			if written >= len(dst) {
				return consumed, written, false, ErrBufferTooSmall
			}

			dst[written] = '\n'
			written++
			consumed++
			d.lineLen = 0
			d.state = dataStateLineStart

		case dataStateDot:
			if x == '.' {
				if d.lineLen >= MaxDataLine-2 {
					return consumed, written, false, ErrLimitExceeded
				}

				if written >= len(dst) {
					return consumed, written, false, ErrBufferTooSmall
				}

				dst[written] = '.'
				written++
				consumed++
				d.lineLen++
				d.state = dataStateLine
				continue
			}

			if x == '\r' {
				consumed++
				d.state = dataStateDotCR
				continue
			}

			if x == '\n' {
				return consumed, written, false, ErrInvalidSyntax
			}

			if d.lineLen >= MaxDataLine-2 {
				return consumed, written, false, ErrLimitExceeded
			}

			if written >= len(dst) {
				return consumed, written, false, ErrBufferTooSmall
			}

			dst[written] = x
			written++
			consumed++
			d.lineLen++
			d.state = dataStateLine

		case dataStateDotCR:
			if x != '\n' {
				return consumed, written, false, ErrInvalidSyntax
			}

			consumed++
			d.state = dataStateDone
			return consumed, written, true, nil

		case dataStateDone:
			return consumed, written, true, nil
		}
	}

	return consumed, written, d.state == dataStateDone, nil
}

// DecodeCommandLine decodes one SMTP command line from the beginning of src into
// dst. It returns the number of input bytes consumed, including CRLF.
//
// The command line must end with CRLF and must not exceed MaxCommandLine
// octets. If src contains multiple commands, only the first is consumed and
// the remainder is left untouched. The destination is reset before decoding
// and on every error, so no stale views remain. On ErrIncomplete, ErrInvalidSyntax,
// ErrLimitExceeded, ErrUnsupported, or ErrDescriptorExhausted consumed is zero
// and dst is reset. For ErrIncomplete the caller may append more bytes and
// retry; other errors require new input.
//
// The len of params is the maximum number of ESMTP parameter descriptors that
// may be decoded. Each successfully decoded Parameter aliases src.
func (d *Decoder) DecodeCommandLine(src []byte, dst *CommandLine, params []Parameter) (int, error) {
	if dst == nil {
		return 0, ErrInvalidArgument
	}

	*dst = CommandLine{}
	clear(params)

	if len(src) == 0 {
		return 0, ErrIncomplete
	}

	limit := min(len(src), MaxCommandLine)

	lf := -1
	for i := range limit {
		x := src[i]
		if x == '\r' {
			if i+1 < len(src) {
				if src[i+1] != '\n' {
					return 0, ErrInvalidSyntax
				}

				if i+1 >= MaxCommandLine {
					return 0, ErrLimitExceeded
				}
			}
		}

		if x == '\n' {
			if i == 0 || src[i-1] != '\r' {
				return 0, ErrInvalidSyntax
			}

			lf = i
			break
		}
	}

	if lf < 0 {
		if len(src) >= MaxCommandLine {
			return 0, ErrLimitExceeded
		}

		return 0, ErrIncomplete
	}

	contentLen := lf - 1
	if contentLen <= 0 {
		return 0, ErrInvalidSyntax
	}

	line := src[:contentLen]
	word, arg, hasArg := bytes.Cut(line, []byte(" "))
	if len(word) < 4 {
		return 0, ErrInvalidSyntax
	}

	for _, x := range word {
		if x >= 0x80 {
			return 0, ErrUnsupported
		}

		if !d.isAlpha(x) {
			return 0, ErrInvalidSyntax
		}
	}

	if hasArg && (len(arg) == 0 || arg[0] == ' ') {
		return 0, ErrInvalidSyntax
	}

	dst.Verb = word

	var err error

	switch {
	case d.equalFold(dst.Verb, "EHLO"), d.equalFold(dst.Verb, "HELO"):
		if !hasArg {
			err = ErrInvalidSyntax
			break
		}

		err = d.validateDomainBytes(arg, false)
		if err == nil {
			dst.Argument = arg
		}

	case d.equalFold(dst.Verb, "MAIL"):
		if !hasArg {
			err = ErrInvalidSyntax
			break
		}

		err = d.parseEnvelope(dst, arg, "FROM:", true, false, params)

	case d.equalFold(dst.Verb, "RCPT"):
		if !hasArg {
			err = ErrInvalidSyntax
			break
		}

		err = d.parseEnvelope(dst, arg, "TO:", false, true, params)

	case d.equalFold(dst.Verb, "DATA"), d.equalFold(dst.Verb, "RSET"),
		d.equalFold(dst.Verb, "QUIT"), d.equalFold(dst.Verb, "STARTTLS"):
		if hasArg {
			err = ErrInvalidSyntax
		}

	case d.equalFold(dst.Verb, "VRFY"), d.equalFold(dst.Verb, "EXPN"):
		if !hasArg {
			err = ErrInvalidSyntax
			break
		}

		err = d.validateText(arg)
		if err == nil {
			dst.Argument = arg
		}

	case d.equalFold(dst.Verb, "HELP"), d.equalFold(dst.Verb, "NOOP"):
		if hasArg {
			err = d.validateText(arg)
			if err == nil {
				dst.Argument = arg
			}
		}

	case d.equalFold(dst.Verb, "AUTH"):
		if !hasArg {
			err = ErrInvalidSyntax
			break
		}

		err = d.validateText(arg)
		if err == nil {
			dst.Argument = arg
		}

	case d.equalFold(dst.Verb, "BDAT"):
		if !hasArg {
			err = ErrInvalidSyntax
			break
		}

		err = d.validateBDATArgumentBytes(arg)
		if err == nil {
			dst.Argument = arg
		}

	default:
		if hasArg {
			err = d.validateText(arg)
			if err == nil {
				dst.Argument = arg
			}
		}
	}

	if err != nil {
		*dst = CommandLine{}
		return 0, err
	}

	return lf + 1, nil
}

// DecodeReply decodes one complete SMTP reply from the beginning of src into
// dst. It returns the number of input bytes consumed, including all CRLF line
// terminators of the reply. Trailing bytes belonging to another reply or
// command are left untouched.
//
// Every line must have a valid 2xx-5xx code, a space or hyphen delimiter after
// the code, printable ASCII text, and end with CRLF; each line must not exceed
// MaxReplyLine octets. All physical lines of a multiline reply must carry the
// same reply code, and a final space-delimited line terminates the reply.
//
// The destination is reset before decoding and on every error. The len of lines is the
// maximum number of physical reply lines that may be decoded. On
// ErrIncomplete, ErrInvalidSyntax, ErrLimitExceeded, ErrUnsupported, or
// ErrDescriptorExhausted consumed is zero and dst is reset; only ErrIncomplete
// is retryable after appending more input. Decoded line Text slices alias src.
func (d *Decoder) DecodeReply(src []byte, dst *Reply, lines []ReplyLine) (int, error) {
	if dst == nil {
		return 0, ErrInvalidArgument
	}

	*dst = Reply{}
	clear(lines)

	var err error
	pos := 0
	count := 0
	firstCode := 0
	final := false

	for !final {
		if pos >= len(src) {
			err = ErrIncomplete
			break
		}

		remaining := len(src) - pos
		scan := min(remaining, MaxReplyLine)

		lf := -1
		for j := range scan {
			x := src[pos+j]
			if x == '\r' {
				if j+1 < remaining {
					if src[pos+j+1] != '\n' {
						err = ErrInvalidSyntax
						break
					}

					if j+1 >= MaxReplyLine {
						err = ErrLimitExceeded
						break
					}
				}
			}

			if x == '\n' {
				if j == 0 || src[pos+j-1] != '\r' {
					err = ErrInvalidSyntax
					break
				}

				lf = j
				break
			}
		}

		if err != nil {
			break
		}

		if lf < 0 {
			if remaining >= MaxReplyLine {
				err = ErrLimitExceeded
			} else {
				err = ErrIncomplete
			}

			break
		}

		contentLen := lf - 1
		if contentLen < 3 {
			err = ErrInvalidSyntax
			break
		}

		line := src[pos : pos+contentLen]
		for i := range 3 {
			if line[i] < '0' || line[i] > '9' {
				err = ErrInvalidSyntax
				break
			}
		}

		if err != nil {
			break
		}

		code := int(line[0]-'0')*100 + int(line[1]-'0')*10 + int(line[2]-'0')
		if !d.validCode(code) {
			err = ErrInvalidSyntax
			break
		}

		delim := byte(' ')
		text := line[3:]
		if contentLen > 3 {
			delim = line[3]
			if delim != ' ' && delim != '-' {
				err = ErrInvalidSyntax
				break
			}

			text = line[4:]
			if err = d.validateReplyTextBytes(text); err != nil {
				break
			}
		}

		if count == 0 {
			firstCode = code
		} else if code != firstCode {
			err = ErrInvalidSyntax
			break
		}

		if count >= len(lines) {
			err = ErrDescriptorExhausted
			break
		}

		lines[count] = ReplyLine{Code: code, Text: text}
		count++
		pos += lf + 1

		if delim == ' ' {
			final = true
		}
	}

	if err != nil {
		clear(lines[:count])
		*dst = Reply{}
		return 0, err
	}

	dst.Code = firstCode
	dst.Lines = lines[:count]
	return pos, nil
}
