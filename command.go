package smtp

// Recognized SMTP command words as byte slices ready for CommandLine.Verb.
// Callers must treat them as read-only; internal parsing compares ASCII string
// literals, while Client uses these slices when constructing outgoing commands.
var (
	CommandEHLO     = []byte("EHLO")
	CommandHELO     = []byte("HELO")
	CommandMAIL     = []byte("MAIL")
	CommandRCPT     = []byte("RCPT")
	CommandDATA     = []byte("DATA")
	CommandRSET     = []byte("RSET")
	CommandNOOP     = []byte("NOOP")
	CommandQUIT     = []byte("QUIT")
	CommandVRFY     = []byte("VRFY")
	CommandEXPN     = []byte("EXPN")
	CommandHELP     = []byte("HELP")
	CommandSTARTTLS = []byte("STARTTLS")
	CommandAUTH     = []byte("AUTH")
	CommandBDAT     = []byte("BDAT")
)

// Parameter is one ESMTP parameter of MAIL FROM or RCPT TO. On decode, Key and
// Value are views into the decoded command line; they remain valid only while
// the caller keeps that input buffer unchanged. HasValue distinguishes
// "SIZE=10" from "SIZE".
type Parameter struct {
	Key      []byte
	Value    []byte
	HasValue bool
}

// CommandLine is a decoded or to-be-encoded SMTP command line.
//
// Verb holds the command word bytes (for example []byte("MAIL")). For decoded
// lines it is a view into the source line. Path contains the mailbox inside
// <> for MAIL FROM and RCPT TO, excluding the angle brackets (empty only for a
// valid null reverse path), and Params contains ESMTP parameter descriptors.
// For other commands, Argument is the raw bytes after the single separating
// space. Message headers are never parsed here.
type CommandLine struct {
	Verb     []byte
	Argument []byte
	Path     []byte
	Params   []Parameter
}
