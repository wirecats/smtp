package smtp

// Recognized SMTP command words as fixed-size byte arrays. Callers must treat
// them as read-only. Internal parsing comparisons use ASCII string literals, so
// mutating these variables does not change codec recognition; use EHLO[:] for
// a []byte view when constructing commands.
var (
	EHLO     = [4]byte{'E', 'H', 'L', 'O'}
	HELO     = [4]byte{'H', 'E', 'L', 'O'}
	MAIL     = [4]byte{'M', 'A', 'I', 'L'}
	RCPT     = [4]byte{'R', 'C', 'P', 'T'}
	DATA     = [4]byte{'D', 'A', 'T', 'A'}
	RSET     = [4]byte{'R', 'S', 'E', 'T'}
	NOOP     = [4]byte{'N', 'O', 'O', 'P'}
	QUIT     = [4]byte{'Q', 'U', 'I', 'T'}
	VRFY     = [4]byte{'V', 'R', 'F', 'Y'}
	EXPN     = [4]byte{'E', 'X', 'P', 'N'}
	HELP     = [4]byte{'H', 'E', 'L', 'P'}
	STARTTLS = [8]byte{'S', 'T', 'A', 'R', 'T', 'T', 'L', 'S'}
	AUTH     = [4]byte{'A', 'U', 'T', 'H'}
	BDAT     = [4]byte{'B', 'D', 'A', 'T'}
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

// Command is a decoded or to-be-encoded SMTP command.
//
// Command is the command word bytes (for example []byte("MAIL")). For decoded
// commands it is a view into the source line. Path contains the mailbox inside
// <> for MAIL FROM and RCPT TO, excluding the angle brackets (empty only for a
// valid null reverse path), and Params contains ESMTP parameter descriptors.
// For other commands, Argument is the raw bytes after the single separating
// space. Message headers are never parsed here.
type Command struct {
	Command  []byte
	Argument []byte
	Path     []byte
	Params   []Parameter
}
