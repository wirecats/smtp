package smtp

import (
	"bytes"
	"errors"
	"testing"
)

var (
	testEncoder Encoder
	testDecoder Decoder
)

func TestDecodeCommandLineMandatory(t *testing.T) {
	params := make([]Parameter, 8)

	tests := []struct {
		name        string
		wire        string
		wantCommand []byte
		wantArg     string
		wantPath    string
		wantParams  []Parameter
		wantUsed    int
	}{
		{"ehlo domain", "EHLO example.com\r\n", []byte("EHLO"), "example.com", "", nil, 0},
		{"helo address literal", "helo [127.0.0.1]\r\n", []byte("helo"), "[127.0.0.1]", "", nil, 0},
		{"ehlo ipv6 literal", "EHLO [IPv6:2001:db8::1]\r\n", []byte("EHLO"), "[IPv6:2001:db8::1]", "", nil, 0},
		{"ehlo general literal", "EHLO [foo-bar:abc123]\r\n", []byte("EHLO"), "[foo-bar:abc123]", "", nil, 0},
		{"mail null path", "MAIL FROM:<>\r\n", []byte("MAIL"), "", "", nil, 0},
		{"mail simple", "MAIL FROM:<user@example.com>\r\n", []byte("MAIL"), "", "user@example.com", nil, 0},
		{"mail quoted local", "MAIL FROM:<\"a b\\\"c>d\"@example.com>\r\n", []byte("MAIL"), "", "\"a b\\\"c>d\"@example.com", nil, 0},
		{"mail params", "mail from:<a@b> SIZE=123 BODY=8BITMIME SMTPUTF8\r\n", []byte("mail"), "", "a@b", []Parameter{
			{Key: []byte("SIZE"), Value: []byte("123"), HasValue: true},
			{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true},
			{Key: []byte("SMTPUTF8"), HasValue: false},
		}, 0},
		{"rcpt simple", "RCPT TO:<postmaster@[127.0.0.1]>\r\n", []byte("RCPT"), "", "postmaster@[127.0.0.1]", nil, 0},
		{"rcpt params", "RCPT TO:<a@b> NOTIFY=FAILURE\r\n", []byte("RCPT"), "", "a@b", []Parameter{
			{Key: []byte("NOTIFY"), Value: []byte("FAILURE"), HasValue: true},
		}, 0},
		{"data", "DATA\r\n", []byte("DATA"), "", "", nil, 0},
		{"rset", "RSET\r\n", []byte("RSET"), "", "", nil, 0},
		{"noop", "NOOP\r\n", []byte("NOOP"), "", "", nil, 0},
		{"noop arg", "NOOP hello world\r\n", []byte("NOOP"), "hello world", "", nil, 0},
		{"quit", "QUIT\r\n", []byte("QUIT"), "", "", nil, 0},
		{"vrfy", "VRFY \"a b\"@example.com\r\n", []byte("VRFY"), "\"a b\"@example.com", "", nil, 0},
		{"expn", "EXPN list@example.com\r\n", []byte("EXPN"), "list@example.com", "", nil, 0},
		{"help", "HELP\r\n", []byte("HELP"), "", "", nil, 0},
		{"help topic", "HELP MAIL\r\n", []byte("HELP"), "MAIL", "", nil, 0},
		{"unknown", "XFOO bar baz\r\n", []byte("XFOO"), "bar baz", "", nil, 0},
		{"starttls", "STARTTLS\r\n", []byte("STARTTLS"), "", "", nil, 0},
		{"auth", "AUTH PLAIN dGVzdA==\r\n", []byte("AUTH"), "PLAIN dGVzdA==", "", nil, 0},
		{"bdat", "BDAT 123 LAST\r\n", []byte("BDAT"), "123 LAST", "", nil, 0},
		{"bdat no last", "BDAT 0\r\n", []byte("BDAT"), "0", "", nil, 0},
		{"pipelined suffix", "NOOP\r\nQUIT\r\n", []byte("NOOP"), "", "", nil, 6},
		{"tab in argument", "NOOP a\tb\r\n", []byte("NOOP"), "a\tb", "", nil, 0},
		{"quoted empty local", "MAIL FROM:<\"\"@example.com>\r\n", []byte("MAIL"), "", "\"\"@example.com", nil, 0},
		{"local escaped backslash", "MAIL FROM:<\"a\\\\b\"@example.com>\r\n", []byte("MAIL"), "", "\"a\\\\b\"@example.com", nil, 0},
		{"ipv6 lowercase", "EHLO [ipv6:::1]\r\n", []byte("EHLO"), "[ipv6:::1]", "", nil, 0},
		{"general tag upper", "EHLO [TAG:x]\r\n", []byte("EHLO"), "[TAG:x]", "", nil, 0},
		{"domain hyphen", "EHLO a-b.example\r\n", []byte("EHLO"), "a-b.example", "", nil, 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			clear(params)

			var cmd CommandLine
			consumed, err := testDecoder.DecodeCommandLine([]byte(tt.wire), &cmd, params)
			if err != nil {
				t.Fatalf("testDecoder.DecodeCommandLine(%q) error = %v", tt.wire, err)
			}

			wantUsed := tt.wantUsed
			if wantUsed == 0 {
				wantUsed = len(tt.wire)
			}

			if consumed != wantUsed {
				t.Fatalf("consumed = %d, want %d", consumed, wantUsed)
			}

			if !bytes.Equal(cmd.Verb, tt.wantCommand) {
				t.Fatalf("Verb = %q, want %q", cmd.Verb, tt.wantCommand)
			}

			if string(cmd.Argument) != tt.wantArg {
				t.Fatalf("Argument = %q, want %q", cmd.Argument, tt.wantArg)
			}

			if string(cmd.Path) != tt.wantPath {
				t.Fatalf("Path = %q, want %q", cmd.Path, tt.wantPath)
			}

			if len(cmd.Params) != len(tt.wantParams) {
				t.Fatalf("len(Params) = %d, want %d", len(cmd.Params), len(tt.wantParams))
			}

			for i := range tt.wantParams {
				got := cmd.Params[i]
				want := tt.wantParams[i]
				if !bytes.Equal(got.Key, want.Key) || !bytes.Equal(got.Value, want.Value) || got.HasValue != want.HasValue {
					t.Fatalf("Params[%d] = %+v, want %+v", i, got, want)
				}
			}

			if !bytes.HasPrefix([]byte(tt.wire), cmd.Verb) {
				t.Fatalf("Verb = %q is not a view of input", cmd.Verb)
			}
		})
	}
}

func TestDecodeCommandLineSplitAtEveryPoint(t *testing.T) {
	wire := []byte("MAIL FROM:<a@example.com> SIZE=10\r\n")
	for split := 0; split < len(wire); split++ {
		var cmd CommandLine
		params := make([]Parameter, 2)
		consumed, err := testDecoder.DecodeCommandLine(wire[:split], &cmd, params)
		if !errors.Is(err, ErrIncomplete) || consumed != 0 {
			t.Fatalf("split %d: got (%d, %v), want (0, ErrIncomplete)", split, consumed, err)
		}

		if len(cmd.Verb) != 0 || cmd.Argument != nil || cmd.Path != nil || cmd.Params != nil {
			t.Fatalf("split %d: destination not reset on incomplete: %+v", split, cmd)
		}
	}

	var cmd CommandLine
	params := make([]Parameter, 2)
	consumed, err := testDecoder.DecodeCommandLine(wire, &cmd, params)
	if err != nil || consumed != len(wire) {
		t.Fatalf("full input: got (%d, %v)", consumed, err)
	}
}

func TestDecodeCommandLineErrors(t *testing.T) {
	maxOK := "NOOP " + string(bytes.Repeat([]byte("a"), 505)) + "\r\n"
	if len(maxOK) != MaxCommandLine {
		t.Fatalf("fixture length = %d", len(maxOK))
	}

	tooLong := "NOOP " + string(bytes.Repeat([]byte("a"), 506)) + "\r\n"
	domainTooLong := "EHLO " + string(bytes.Repeat([]byte("a"), 64)) + ".com\r\n"
	domainTotalTooLong := "EHLO " + string(bytes.Repeat([]byte("a."), 127)) + "ab\r\n"
	pathTooLong := "MAIL FROM:<" + string(bytes.Repeat([]byte("a"), 254)) + "@b>\r\n"
	localTooLong := "MAIL FROM:<" + string(bytes.Repeat([]byte("a"), 65)) + "@b>\r\n"

	tests := []struct {
		name    string
		wire    string
		wantErr error
	}{
		{"empty", "", ErrIncomplete},
		{"split crlf", "NOOP\r", ErrIncomplete},
		{"split lf only", "NOOP", ErrIncomplete},
		{"bare lf", "NOOP\n", ErrInvalidSyntax},
		{"bare cr mid", "NOOP\rX\r\n", ErrInvalidSyntax},
		{"empty line", "\r\n", ErrInvalidSyntax},
		{"just crlf", "\r\n", ErrInvalidSyntax},
		{"short command", "NOO\r\n", ErrInvalidSyntax},
		{"non-alpha command", "NO0P\r\n", ErrInvalidSyntax},
		{"non-alpha command long", "NOOPX!\r\n", ErrInvalidSyntax},
		{"high byte command", "\xc3\xa9XOO\r\n", ErrUnsupported},
		{"trailing space", "NOOP \r\n", ErrInvalidSyntax},
		{"double space arg", "NOOP  x\r\n", ErrInvalidSyntax},
		{"control arg", "NOOP \x01\r\n", ErrInvalidSyntax},
		{"del arg", "NOOP \x7f\r\n", ErrInvalidSyntax},
		{"high arg", "NOOP \xc3\xa9\r\n", ErrUnsupported},
		{"line too long incomplete", tooLong[:MaxCommandLine], ErrLimitExceeded},
		{"line too long complete", tooLong, ErrLimitExceeded},
		{"max line accepted", maxOK, nil},
		{"ehlo missing arg", "EHLO\r\n", ErrInvalidSyntax},
		{"ehlo empty arg", "EHLO \r\n", ErrInvalidSyntax},
		{"ehlo leading dot domain", "EHLO .example.com\r\n", ErrInvalidSyntax},
		{"ehlo trailing dot domain", "EHLO example.com.\r\n", ErrInvalidSyntax},
		{"ehlo double dot domain", "EHLO a..b\r\n", ErrInvalidSyntax},
		{"ehlo bad char domain", "EHLO a_b\r\n", ErrInvalidSyntax},
		{"ehlo leading hyphen", "EHLO -a\r\n", ErrInvalidSyntax},
		{"ehlo trailing hyphen", "EHLO a-\r\n", ErrInvalidSyntax},
		{"ehlo high domain", "EHLO \xc3\xa9.com\r\n", ErrUnsupported},
		{"ehlo label too long", domainTooLong, ErrLimitExceeded},
		{"ehlo domain too long", domainTotalTooLong, ErrLimitExceeded},
		{"literal empty", "EHLO []\r\n", ErrInvalidSyntax},
		{"literal unclosed", "EHLO [127.0.0.1\r\n", ErrInvalidSyntax},
		{"literal ipv6 empty", "EHLO [IPv6:]\r\n", ErrInvalidSyntax},
		{"literal ipv6 no colon", "EHLO [IPv6:abcd]\r\n", ErrInvalidSyntax},
		{"literal ipv6 bad char", "EHLO [IPv6:zz:1]\r\n", ErrInvalidSyntax},
		{"literal ipv6 high", "EHLO [IPv6:\xc3\xa9:1]\r\n", ErrUnsupported},
		{"literal high in prefix", "EHLO [\xc3\xa9]\r\n", ErrUnsupported},
		{"literal general empty tag", "EHLO [:abc]\r\n", ErrInvalidSyntax},
		{"literal general empty content", "EHLO [tag:]\r\n", ErrInvalidSyntax},
		{"literal general long tag", "EHLO [" + string(bytes.Repeat([]byte("a"), 64)) + ":x]\r\n", ErrLimitExceeded},
		{"literal general hyphen first", "EHLO [-a:x]\r\n", ErrInvalidSyntax},
		{"literal general hyphen last", "EHLO [a-:x]\r\n", ErrInvalidSyntax},
		{"literal general bad tag char", "EHLO [a_b:x]\r\n", ErrInvalidSyntax},
		{"literal general bad content", "EHLO [tag:a b]\r\n", ErrInvalidSyntax},
		{"literal general content bracket", "EHLO [tag:a[b]\r\n", ErrInvalidSyntax},
		{"literal general content backslash", "EHLO [tag:a\\b]\r\n", ErrInvalidSyntax},
		{"literal general high content", "EHLO [tag:\xc3\xa9]\r\n", ErrUnsupported},
		{"literal ipv4 empty octet", "EHLO [127..0.1]\r\n", ErrInvalidSyntax},
		{"literal ipv4 too many", "EHLO [1.2.3.4.5]\r\n", ErrInvalidSyntax},
		{"literal ipv4 too few", "EHLO [1.2.3]\r\n", ErrInvalidSyntax},
		{"literal ipv4 trailing dot", "EHLO [1.2.3.4.]\r\n", ErrInvalidSyntax},
		{"literal ipv4 too big", "EHLO [1.2.3.256]\r\n", ErrInvalidSyntax},
		{"literal ipv4 octet too long", "EHLO [1.2.3.0004]\r\n", ErrInvalidSyntax},
		{"literal ipv4 non digit", "EHLO [1.2.a.4]\r\n", ErrInvalidSyntax},
		{"literal ipv4 high", "EHLO [1.2.\xc3\xa9.4]\r\n", ErrUnsupported},
		{"mail missing arg", "MAIL\r\n", ErrInvalidSyntax},
		{"mail missing from", "MAIL <a@b>\r\n", ErrInvalidSyntax},
		{"mail wrong prefix", "MAIL TO:<a@b>\r\n", ErrInvalidSyntax},
		{"mail missing colon", "MAIL FROM<a@b>\r\n", ErrInvalidSyntax},
		{"mail missing angle", "MAIL FROM:a@b\r\n", ErrInvalidSyntax},
		{"mail unclosed angle", "MAIL FROM:<a@b\r\n", ErrInvalidSyntax},
		{"mail junk after path", "MAIL FROM:<a@b>x\r\n", ErrInvalidSyntax},
		{"mail trailing space after path", "MAIL FROM:<a@b> \r\n", ErrInvalidSyntax},
		{"mail double space before param", "MAIL FROM:<a@b>  SIZE=1\r\n", ErrInvalidSyntax},
		{"mail trailing space after param", "MAIL FROM:<a@b> SIZE=1 \r\n", ErrInvalidSyntax},
		{"mail empty param", "MAIL FROM:<a@b> \r\n", ErrInvalidSyntax},
		{"mail param empty value", "MAIL FROM:<a@b> SIZE=\r\n", ErrInvalidSyntax},
		{"mail param bad key start", "MAIL FROM:<a@b> -SIZE=1\r\n", ErrInvalidSyntax},
		{"mail param bad key char", "MAIL FROM:<a@b> SIZ_E=1\r\n", ErrInvalidSyntax},
		{"mail param bad value control", "MAIL FROM:<a@b> A=\x01\r\n", ErrInvalidSyntax},
		{"mail param value equals", "MAIL FROM:<a@b> A=B=C\r\n", ErrInvalidSyntax},
		{"mail param high key", "MAIL FROM:<a@b> \xc3\xa9=1\r\n", ErrUnsupported},
		{"mail param high value", "MAIL FROM:<a@b> A=\xc3\xa9\r\n", ErrUnsupported},
		{"mail param exhausted", "MAIL FROM:<a@b> A=1 B=2\r\n", ErrDescriptorExhausted},
		{"mail no at", "MAIL FROM:<abc>\r\n", ErrInvalidSyntax},
		{"mail empty local", "MAIL FROM:<@b>\r\n", ErrInvalidSyntax},
		{"mail empty domain", "MAIL FROM:<a@>\r\n", ErrInvalidSyntax},
		{"mail local double dot", "MAIL FROM:<a..b@c>\r\n", ErrInvalidSyntax},
		{"mail local leading dot", "MAIL FROM:<.a@b>\r\n", ErrInvalidSyntax},
		{"mail local trailing dot", "MAIL FROM:<a.@b>\r\n", ErrInvalidSyntax},
		{"mail local bad char", "MAIL FROM:<a,b@c>\r\n", ErrInvalidSyntax},
		{"mail local high", "MAIL FROM:<\xc3\xa9@b>\r\n", ErrUnsupported},
		{"mail quoted unclosed", "MAIL FROM:<\"a@b>\r\n", ErrInvalidSyntax},
		{"mail quoted escape at end", "MAIL FROM:<\"a\\\"@b>\r\n", ErrInvalidSyntax},
		{"mail quoted bad escape", "MAIL FROM:<\"a\\\x01\"@b>\r\n", ErrInvalidSyntax},
		{"mail quoted high escape", "MAIL FROM:<\"a\\\xc3\xa9\"@b>\r\n", ErrUnsupported},
		{"mail quoted high", "MAIL FROM:<\"\xc3\xa9\"@b>\r\n", ErrUnsupported},
		{"mail quoted control", "MAIL FROM:<\"a\x01\"@b>\r\n", ErrInvalidSyntax},
		{"mail quoted inner quote", "MAIL FROM:<\"a\"b\"@c>\r\n", ErrInvalidSyntax},
		{"mail quoted trailing junk", "MAIL FROM:<\"a\"b@c>\r\n", ErrInvalidSyntax},
		{"mail path too long", pathTooLong, ErrLimitExceeded},
		{"mail local too long", localTooLong, ErrLimitExceeded},
		{"rcpt missing arg", "RCPT\r\n", ErrInvalidSyntax},
		{"rcpt null path", "RCPT TO:<>\r\n", ErrInvalidSyntax},
		{"rcpt wrong prefix", "RCPT FROM:<a@b>\r\n", ErrInvalidSyntax},
		{"data with arg", "DATA x\r\n", ErrInvalidSyntax},
		{"rset with arg", "RSET x\r\n", ErrInvalidSyntax},
		{"quit with arg", "QUIT x\r\n", ErrInvalidSyntax},
		{"starttls with arg", "STARTTLS x\r\n", ErrInvalidSyntax},
		{"vrfy missing arg", "VRFY\r\n", ErrInvalidSyntax},
		{"expn missing arg", "EXPN\r\n", ErrInvalidSyntax},
		{"vrfy control", "VRFY \x01\r\n", ErrInvalidSyntax},
		{"auth missing arg", "AUTH\r\n", ErrInvalidSyntax},
		{"bdat missing arg", "BDAT\r\n", ErrInvalidSyntax},
		{"bdat no digits", "BDAT LAST\r\n", ErrInvalidSyntax},
		{"bdat too many digits", "BDAT 123456789012345678901\r\n", ErrInvalidSyntax},
		{"bdat junk", "BDAT 1 x\r\n", ErrInvalidSyntax},
		{"bdat last lowercase", "BDAT 1 last\r\n", nil},
		{"bdat junk after number", "BDAT 1X\r\n", ErrInvalidSyntax},
		{"bdat last wrong", "BDAT 1 LASTX\r\n", ErrInvalidSyntax},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			params := make([]Parameter, 1)

			var cmd CommandLine
			cmd.Verb = []byte("NOOP")
			cmd.Argument = []byte("stale")
			cmd.Path = []byte("stale")
			cmd.Params = params[:1]
			params[0] = Parameter{Key: []byte("stale"), Value: []byte("stale"), HasValue: true}

			consumed, err := testDecoder.DecodeCommandLine([]byte(tt.wire), &cmd, params)
			if tt.wantErr == nil {
				if err != nil || consumed != len(tt.wire) {
					t.Fatalf("got (%d, %v), want (%d, nil)", consumed, err, len(tt.wire))
				}

				return
			}

			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}

			if consumed != 0 {
				t.Fatalf("consumed = %d, want 0", consumed)
			}

			if len(cmd.Verb) != 0 || cmd.Argument != nil || cmd.Path != nil || cmd.Params != nil {
				t.Fatalf("destination not reset on error: %+v", cmd)
			}

			for i := range params {
				if params[i].Key != nil || params[i].Value != nil || params[i].HasValue {
					t.Fatalf("params[%d] not cleared on error: %+v", i, params[i])
				}
			}
		})
	}
}

func TestDecodeCommandLineDescriptorExhaustion(t *testing.T) {
	src := []byte("MAIL FROM:<a@b> A=1 B=2 C=3\r\n")
	params := make([]Parameter, 2)
	var cmd CommandLine
	consumed, err := testDecoder.DecodeCommandLine(src, &cmd, params)
	if !errors.Is(err, ErrDescriptorExhausted) || consumed != 0 {
		t.Fatalf("got (%d, %v), want (0, ErrDescriptorExhausted)", consumed, err)
	}

	if cmd.Params != nil || cmd.Path != nil {
		t.Fatalf("command not reset: %+v", cmd)
	}

	for i := range params {
		if params[i].Key != nil || params[i].Value != nil || params[i].HasValue {
			t.Fatalf("parameter %d retains stale data: %+v", i, params[i])
		}
	}

	params = make([]Parameter, 3)
	consumed, err = testDecoder.DecodeCommandLine(src, &cmd, params)
	if err != nil || consumed != len(src) || len(cmd.Params) != 3 {
		t.Fatalf("with enough descriptors got (%d, %v, %d params)", consumed, err, len(cmd.Params))
	}
}

func TestDecodeCommandLineNilDestination(t *testing.T) {
	consumed, err := testDecoder.DecodeCommandLine([]byte("NOOP\r\n"), nil, nil)
	if !errors.Is(err, ErrInvalidArgument) || consumed != 0 {
		t.Fatalf("got (%d, %v)", consumed, err)
	}
}

func TestEncodeCommandLine(t *testing.T) {
	tests := []struct {
		name string
		cmd  CommandLine
		want string
	}{
		{"unknown", CommandLine{Verb: []byte("XFOO"), Argument: []byte("bar")}, "XFOO bar\r\n"},
		{"unknown no arg", CommandLine{Verb: []byte("XFOO")}, "XFOO\r\n"},
		{"ehlo", CommandLine{Verb: []byte("EHLO"), Argument: []byte("example.com")}, "EHLO example.com\r\n"},
		{"helo literal", CommandLine{Verb: []byte("HELO"), Argument: []byte("[IPv6:::1]")}, "HELO [IPv6:::1]\r\n"},
		{"mail null", CommandLine{Verb: []byte("MAIL")}, "MAIL FROM:<>\r\n"},
		{"mail path params", CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{
			{Key: []byte("SIZE"), Value: []byte("10"), HasValue: true},
			{Key: []byte("SMTPUTF8")},
		}}, "MAIL FROM:<a@b> SIZE=10 SMTPUTF8\r\n"},
		{"rcpt", CommandLine{Verb: []byte("RCPT"), Path: []byte("\"a b\"@c")}, "RCPT TO:<\"a b\"@c>\r\n"},
		{"data", CommandLine{Verb: []byte("DATA")}, "DATA\r\n"},
		{"rset", CommandLine{Verb: []byte("RSET")}, "RSET\r\n"},
		{"noop", CommandLine{Verb: []byte("NOOP")}, "NOOP\r\n"},
		{"noop arg", CommandLine{Verb: []byte("NOOP"), Argument: []byte("x y")}, "NOOP x y\r\n"},
		{"quit", CommandLine{Verb: []byte("QUIT")}, "QUIT\r\n"},
		{"vrfy", CommandLine{Verb: []byte("VRFY"), Argument: []byte("user@example.com")}, "VRFY user@example.com\r\n"},
		{"expn", CommandLine{Verb: []byte("EXPN"), Argument: []byte("list")}, "EXPN list\r\n"},
		{"help", CommandLine{Verb: []byte("HELP")}, "HELP\r\n"},
		{"help arg", CommandLine{Verb: []byte("HELP"), Argument: []byte("MAIL")}, "HELP MAIL\r\n"},
		{"starttls", CommandLine{Verb: []byte("STARTTLS")}, "STARTTLS\r\n"},
		{"auth", CommandLine{Verb: []byte("AUTH"), Argument: []byte("PLAIN =")}, "AUTH PLAIN =\r\n"},
		{"bdat", CommandLine{Verb: []byte("BDAT"), Argument: []byte("10 LAST")}, "BDAT 10 LAST\r\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst := make([]byte, len(tt.want)+2)
			dst[len(tt.want)] = 0xaa
			dst[len(tt.want)+1] = 0xbb
			written, err := testEncoder.EncodeCommandLine(dst, &tt.cmd)
			if err != nil {
				t.Fatalf("EncodeCommandLine error = %v", err)
			}

			if written != len(tt.want) {
				t.Fatalf("written = %d, want %d", written, len(tt.want))
			}

			if string(dst[:written]) != tt.want {
				t.Fatalf("encoded = %q, want %q", dst[:written], tt.want)
			}

			if dst[written] != 0xaa || dst[written+1] != 0xbb {
				t.Fatal("guard bytes overwritten")
			}

			exact := make([]byte, len(tt.want))
			written, err = testEncoder.EncodeCommandLine(exact, &tt.cmd)
			if err != nil || written != len(exact) || string(exact) != tt.want {
				t.Fatalf("exact capacity: (%d, %v, %q)", written, err, exact)
			}

			if len(exact) > 0 {
				short := make([]byte, len(exact)-1)
				for i := range short {
					short[i] = 0xcc
				}

				written, err = testEncoder.EncodeCommandLine(short, &tt.cmd)
				if !errors.Is(err, ErrBufferTooSmall) || written != 0 {
					t.Fatalf("one byte short: (%d, %v)", written, err)
				}

				for i := range short {
					if short[i] != 0xcc {
						t.Fatalf("short buffer modified at %d", i)
					}
				}
			}
		})
	}
}

func TestEncodeCommandLineErrors(t *testing.T) {
	tooLongArg := bytes.Repeat([]byte("a"), MaxCommandLine)
	tooLongPath := append(bytes.Repeat([]byte("a"), MaxPathLength), '@')

	tests := []struct {
		name    string
		cmd     *CommandLine
		wantErr error
	}{
		{"nil", nil, ErrInvalidArgument},
		{"empty command", &CommandLine{}, ErrInvalidSyntax},
		{"unknown short", &CommandLine{Verb: []byte("ABC")}, ErrInvalidSyntax},
		{"unknown non-alpha", &CommandLine{Verb: []byte("AB1D")}, ErrInvalidSyntax},
		{"unknown high", &CommandLine{Verb: []byte("AB\xc3\xa9")}, ErrUnsupported},
		{"unknown bad arg", &CommandLine{Verb: []byte("XFOO"), Argument: []byte("a\r\nb")}, ErrInvalidSyntax},
		{"ehlo missing", &CommandLine{Verb: []byte("EHLO")}, ErrInvalidSyntax},
		{"ehlo bad domain", &CommandLine{Verb: []byte("EHLO"), Argument: []byte("bad_domain")}, ErrInvalidSyntax},
		{"ehlo high domain", &CommandLine{Verb: []byte("EHLO"), Argument: []byte("\xc3\xa9")}, ErrUnsupported},
		{"mail bad path", &CommandLine{Verb: []byte("MAIL"), Path: []byte("bad")}, ErrInvalidSyntax},
		{"mail high path", &CommandLine{Verb: []byte("MAIL"), Path: []byte("\xc3\xa9@b")}, ErrUnsupported},
		{"mail path too long", &CommandLine{Verb: []byte("MAIL"), Path: tooLongPath}, ErrLimitExceeded},
		{"rcpt missing path", &CommandLine{Verb: []byte("RCPT")}, ErrInvalidSyntax},
		{"rcpt bad path", &CommandLine{Verb: []byte("RCPT"), Path: []byte("a")}, ErrInvalidSyntax},
		{"params empty key", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("KEY")}, {Key: nil}}}, ErrInvalidSyntax},
		{"params key bad start", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("-A")}}}, ErrInvalidSyntax},
		{"params key bad char", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("A_B")}}}, ErrInvalidSyntax},
		{"params key high", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("\xc3\xa9")}}}, ErrUnsupported},
		{"params empty value", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("A"), HasValue: true}}}, ErrInvalidSyntax},
		{"params value equals", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("A"), Value: []byte("B=C"), HasValue: true}}}, ErrInvalidSyntax},
		{"params value high", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("A"), Value: []byte("\xc3\xa9"), HasValue: true}}}, ErrUnsupported},
		{"params too long", &CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b"), Params: []Parameter{{Key: []byte("A"), Value: bytes.Repeat([]byte("x"), 500), HasValue: true}}}, ErrLimitExceeded},
		{"vrfy missing", &CommandLine{Verb: []byte("VRFY")}, ErrInvalidSyntax},
		{"vrfy crlf", &CommandLine{Verb: []byte("VRFY"), Argument: []byte("a\rb")}, ErrInvalidSyntax},
		{"auth missing", &CommandLine{Verb: []byte("AUTH")}, ErrInvalidSyntax},
		{"auth control", &CommandLine{Verb: []byte("AUTH"), Argument: []byte("a\x00")}, ErrInvalidSyntax},
		{"bdat missing", &CommandLine{Verb: []byte("BDAT")}, ErrInvalidSyntax},
		{"bdat bad", &CommandLine{Verb: []byte("BDAT"), Argument: []byte("x")}, ErrInvalidSyntax},
		{"help crlf", &CommandLine{Verb: []byte("HELP"), Argument: []byte("a\nb")}, ErrInvalidSyntax},
		{"noop leading space", &CommandLine{Verb: []byte("NOOP"), Argument: []byte(" x")}, ErrInvalidSyntax},
		{"noop too long", &CommandLine{Verb: []byte("NOOP"), Argument: tooLongArg}, ErrLimitExceeded},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst := make([]byte, 1024)
			written, err := testEncoder.EncodeCommandLine(dst, tt.cmd)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}

			if written != 0 {
				t.Fatalf("written = %d, want 0", written)
			}
		})
	}
}

func TestCommandResetAndRoundTrip(t *testing.T) {
	fixtures := []string{
		"EHLO example.com\r\n",
		"HELO [127.0.0.1]\r\n",
		"MAIL FROM:<>\r\n",
		"MAIL FROM:<\"a b\"@example.com> SIZE=100 SMTPUTF8\r\n",
		"RCPT TO:<postmaster@[IPv6:2001:db8::1]> NOTIFY=FAILURE\r\n",
		"DATA\r\n",
		"RSET\r\n",
		"NOOP\r\n",
		"NOOP ignored text\r\n",
		"QUIT\r\n",
		"VRFY user@example.com\r\n",
		"EXPN list@example.com\r\n",
		"HELP MAIL\r\n",
		"STARTTLS\r\n",
		"AUTH PLAIN dGVzdA==\r\n",
		"BDAT 10 LAST\r\n",
		"XFOO arbitrary argument\r\n",
	}

	var cmd CommandLine
	params := make([]Parameter, 8)

	for _, fixture := range fixtures {
		consumed, err := testDecoder.DecodeCommandLine([]byte(fixture), &cmd, params)
		if err != nil || consumed != len(fixture) {
			t.Fatalf("decode %q: (%d, %v)", fixture, consumed, err)
		}

		dst := make([]byte, MaxCommandLine)
		var written int
		written, err = testEncoder.EncodeCommandLine(dst, &cmd)
		if err != nil {
			t.Fatalf("encode %q: %v", fixture, err)
		}

		if string(dst[:written]) != fixture {
			t.Fatalf("round trip %q -> %q", fixture, dst[:written])
		}
	}

	cmd = CommandLine{}
	if len(cmd.Verb) != 0 || cmd.Argument != nil || cmd.Path != nil || cmd.Params != nil {
		t.Fatalf("Reset did not clear command: %+v", cmd)
	}

	var p Parameter
	p.Key = []byte("k")
	p.Value = []byte("v")
	p.HasValue = true
	p = Parameter{}
	if p.Key != nil || p.Value != nil || p.HasValue {
		t.Fatalf("Reset did not clear parameter: %+v", p)
	}

	// Canonicalize case and reuse the same destination after an error.
	var reused CommandLine
	consumed, err := testDecoder.DecodeCommandLine([]byte("ehlo EXAMPLE.com\r\n"), &reused, params)
	if err != nil || consumed != 18 || !bytes.Equal(reused.Verb, []byte("ehlo")) {
		t.Fatalf("lowercase decode: (%d, %v, %+v)", consumed, err, reused)
	}

	dst := make([]byte, 64)
	var written int
	written, err = testEncoder.EncodeCommandLine(dst, &reused)
	if err != nil || string(dst[:written]) != "EHLO EXAMPLE.com\r\n" {
		t.Fatalf("canonical encode: (%d, %v, %q)", written, err, dst[:written])
	}

	consumed, err = testDecoder.DecodeCommandLine([]byte("BAD\r\n"), &reused, params)
	if !errors.Is(err, ErrInvalidSyntax) || consumed != 0 {
		t.Fatalf("reuse error: (%d, %v)", consumed, err)
	}

	if len(reused.Verb) != 0 || reused.Params != nil {
		t.Fatalf("reused command retains stale data: %+v", reused)
	}
}
