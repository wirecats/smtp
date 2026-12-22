package smtp

// Header is one message header field used by Message.
type Header struct {
	Name  string
	Value string
}

// Message is an SMTP mail transaction with a simple RFC 5322-style header
// block and plaintext body. From and Recipients are also used as the SMTP
// envelope when the message is passed to Client.SendMessage.
//
// Message composition is a convenience for applications. Core codecs still
// treat mail data as opaque bytes and do not parse MIME or RFC 5322 messages.
// EncodeMessage and Client.SendMessage normalize body line endings to CRLF and
// reject CR/LF injection in envelope and header values without allocating
// hidden buffers.
type Message struct {
	From       string
	Recipients []string
	Subject    string
	Headers    []Header
	Body       []byte
}
