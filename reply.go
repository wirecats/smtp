package smtp

// ReplyLine is one physical line of an SMTP reply. On decode, Text is a view
// into the input buffer and excludes the three-digit code, delimiter, and CRLF.
// Code is populated on decode and ignored on encode.
type ReplyLine struct {
	Code int
	Text []byte
}

// Reply is a decoded or to-be-encoded SMTP reply.
//
// On decode, Lines holds one descriptor per physical reply line and Text is
// nil. For encoding, if Lines is empty, Text forms a single-line reply. If
// Lines is non-empty, its elements are encoded as a multiline reply using
// continuation delimiters between elements and a final space on the last line;
// a one-element Lines slice is encoded as a single-line reply.
type Reply struct {
	Code  int
	Text  []byte
	Lines []ReplyLine
}
