package smtp

// Validator validates SMTP wire syntax values and message DTOs without
// encoding or decoding them. The zero value is ready for use and allows ASCII
// content only; use NewValidator or WithSMTPUTF8 to enable RFC 6531 UTF-8
// validation for envelope paths and message header values. A Validator is
// stateless after configuration and safe for concurrent use.
type Validator struct {
	syntax

	smtpUTF8 bool
}

// NewValidator returns a ready-to-use Validator. Its zero value is also ready
// for use.
func NewValidator(opts ...Option) *Validator {
	var cfg codecOptions
	for _, opt := range opts {
		opt(&cfg)
	}

	return &Validator{smtpUTF8: cfg.smtpUTF8}
}

// ValidateHeaderName reports whether name is a valid RFC 5322 header field name.
func (v *Validator) ValidateHeaderName(name string) error {
	return v.validateHeaderName(name)
}

// ValidateHeaderValue reports whether value is safe as a message header or envelope value.
// With SMTPUTF8 disabled, non-ASCII bytes are rejected with ErrUnsupported;
// with SMTPUTF8 enabled, valid UTF-8 is accepted.
func (v *Validator) ValidateHeaderValue(value string) error {
	return v.validateHeaderValue(value, v.smtpUTF8)
}

// ValidateDomain reports whether domain is a valid RFC 5321 Domain or
// address-literal. It returns ErrInvalidSyntax, ErrLimitExceeded, or
// ErrUnsupported on failure.
func (v *Validator) ValidateDomain(domain string) error {
	return v.validateDomainBytes([]byte(domain), v.smtpUTF8)
}

// ValidateMailbox reports whether mailbox is a valid RFC 5321 Mailbox without
// surrounding angle brackets. Source routes (A-d-l ":" Mailbox) are rejected
// with ErrInvalidSyntax. It returns ErrInvalidSyntax, ErrLimitExceeded, or
// ErrUnsupported on failure.
func (v *Validator) ValidateMailbox(mailbox string) error {
	return v.validateMailboxBytes([]byte(mailbox), v.smtpUTF8)
}

// ValidateAddressLiteral reports whether literal is a valid RFC 5321
// address-literal including its surrounding square brackets.
func (v *Validator) ValidateAddressLiteral(literal string) error {
	if len(literal) < 2 || literal[0] != '[' || literal[len(literal)-1] != ']' {
		return ErrInvalidSyntax
	}

	return v.validateAddressLiteralBytes([]byte(literal[1 : len(literal)-1]))
}

// ValidateCommandArgument reports whether argument is safe printable ASCII
// text for an SMTP command argument. It rejects non-ASCII bytes, CR/LF,
// control characters (except tab), and a leading space.
func (v *Validator) ValidateCommandArgument(argument string) error {
	return v.validateText([]byte(argument))
}

// ValidateReplyText reports whether text is valid SMTP reply text. It rejects
// non-ASCII bytes, CR/LF, and control characters (except tab).
func (v *Validator) ValidateReplyText(text string) error {
	return v.validateReplyTextBytes([]byte(text))
}

// ValidateBDATArgument reports whether argument is a valid BDAT argument:
// a 1-20 digit chunk size, optionally followed by a space and LAST
// (case-insensitive).
func (v *Validator) ValidateBDATArgument(argument string) error {
	return v.validateBDATArgumentBytes([]byte(argument))
}

// ValidateReplyCode reports whether code is a valid 2xx-5xx SMTP reply code.
func (v *Validator) ValidateReplyCode(code int) error {
	if !v.validCode(code) {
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
func (v *Validator) ValidateMessage(m *Message) error {
	if m == nil {
		return ErrInvalidArgument
	}

	maxLine := MaxDataLine - 2

	if err := v.ValidateHeaderValue(m.From); err != nil {
		return err
	}

	if m.From != "" {
		if err := v.validateMailboxBytes([]byte(m.From), v.smtpUTF8); err != nil {
			return err
		}
	}

	if m.From != "" && len("From: ")+len(m.From) > maxLine {
		return ErrLimitExceeded
	}

	for _, recipient := range m.Recipients {
		if err := v.ValidateHeaderValue(recipient); err != nil {
			return err
		}

		if err := v.validateMailboxBytes([]byte(recipient), v.smtpUTF8); err != nil {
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

	if err := v.ValidateHeaderValue(m.Subject); err != nil {
		return err
	}

	if m.Subject != "" && len("Subject: ")+len(m.Subject) > maxLine {
		return ErrLimitExceeded
	}

	for i := range m.Headers {
		h := &m.Headers[i]
		if err := v.ValidateHeaderName(h.Name); err != nil {
			return err
		}

		if err := v.ValidateHeaderValue(h.Value); err != nil {
			return err
		}

		if len(h.Name)+2+len(h.Value) > maxLine {
			return ErrLimitExceeded
		}
	}

	for pos := 0; pos < len(m.Body); {
		lineEnd, next := v.nextBodyLine(m.Body, pos)
		if lineEnd-pos > maxLine {
			return ErrLimitExceeded
		}

		pos = next
	}

	return nil
}
