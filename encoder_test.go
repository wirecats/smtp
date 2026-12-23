package smtp

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestEncoder(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty message", "", ".\r\n"},
		{"single line", "hello\r\n", "hello\r\n.\r\n"},
		{"empty line", "\r\n", "\r\n.\r\n"},
		{"two lines", "one\r\ntwo\r\n", "one\r\ntwo\r\n.\r\n"},
		{"dot start", ".hello\r\n", "..hello\r\n.\r\n"},
		{"dot only line", ".\r\n", "..\r\n.\r\n"},
		{"dots inside", "a.b\r\n", "a.b\r\n.\r\n"},
		{"dot after empty line", "\r\n.\r\n", "\r\n..\r\n.\r\n"},
		{"tabs spaces", "a\t b\r\n", "a\t b\r\n.\r\n"},
		{"non ascii", "\xff\r\n", "\xff\r\n.\r\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var enc Encoder
			dst := make([]byte, len(tt.want)+8)
			for i := range dst {
				dst[i] = 0xee
			}

			consumed, written, err := enc.EncodeData(dst, []byte(tt.input), true)
			if err != nil || consumed != len(tt.input) {
				t.Fatalf("got (%d, %d, %v)", consumed, written, err)
			}

			if string(dst[:written]) != tt.want {
				t.Fatalf("encoded = %q, want %q", dst[:written], tt.want)
			}

			for i := written; i < len(dst); i++ {
				if dst[i] != 0xee {
					t.Fatalf("guard byte %d modified", i)
				}
			}

			var c, w int
			c, w, err = enc.EncodeData(dst, []byte("ignored"), true)
			if !errors.Is(err, ErrDataComplete) || c != 0 || w != 0 {
				t.Fatalf("after done: (%d, %d, %v), want (0, 0, ErrDataComplete)", c, w, err)
			}

			c, w, err = enc.EncodeData(nil, nil, false)
			if !errors.Is(err, ErrDataComplete) || c != 0 || w != 0 {
				t.Fatalf("empty call after done: (%d, %d, %v), want (0, 0, ErrDataComplete)", c, w, err)
			}

			enc.Reset()
			c, w, err = enc.EncodeData(dst, []byte("reset\r\n"), true)
			if err != nil || c != len("reset\r\n") || string(dst[:w]) != "reset\r\n.\r\n" {
				t.Fatalf("after Reset: (%d, %d, %q, %v)", c, w, dst[:w], err)
			}
		})
	}
}

func TestEncoderSplitAtEveryPoint(t *testing.T) {
	messages := []string{"", "hello\r\n", ".dot\r\n..two\r\n", "\r\n.\r\n"}
	for _, msg := range messages {
		var want bytes.Buffer
		for i := 0; i < len(msg); i++ {
			if i == 0 || msg[i-1] == '\n' {
				if msg[i] == '.' {
					want.WriteByte('.')
				}
			}

			want.WriteByte(msg[i])
		}

		want.WriteString(".\r\n")

		for split := 0; split <= len(msg); split++ {
			var enc Encoder
			dst := make([]byte, len(want.Bytes())+4)
			n1, w1, err := enc.EncodeData(dst, []byte(msg[:split]), false)
			if err != nil || n1 != split {
				t.Fatalf("msg %q split %d first: (%d, %d, %v)", msg, split, n1, w1, err)
			}

			var n2, w2 int
			n2, w2, err = enc.EncodeData(dst[w1:], []byte(msg[split:]), true)
			if err != nil || n2 != len(msg)-split {
				t.Fatalf("msg %q split %d second: (%d, %d, %v)", msg, split, n2, w2, err)
			}

			if got := string(dst[:w1+w2]); got != want.String() {
				t.Fatalf("msg %q split %d: got %q, want %q", msg, split, got, want.String())
			}
		}
	}
}

func TestEncoderFragmentedAndCapacity(t *testing.T) {
	msg := []byte("first line\r\n.second line\r\n\r\nlast\r\n")
	var want bytes.Buffer
	want.WriteString("first line\r\n..second line\r\n\r\nlast\r\n.\r\n")

	// One-byte input and one-byte output chunks, handling ErrBufferTooSmall retries.
	var enc Encoder
	wire := make([]byte, 0, 100)
	srcPos := 0
	finalSent := false
	output := make([]byte, 1)
	for !finalSent || !enc.done {
		chunk := []byte(nil)
		final := false
		if srcPos < len(msg) {
			chunk = msg[srcPos:]
			final = false
		} else {
			final = true
		}

		consumed, written, err := enc.EncodeData(output, chunk, final)
		if err != nil && !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("Encode error = %v", err)
		}

		srcPos += consumed
		wire = append(wire, output[:written]...)
		if final {
			finalSent = true
		}

		if final && err == nil {
			break
		}
	}

	if string(wire) != want.String() {
		t.Fatalf("wire = %q, want %q", wire, want.String())
	}

	if !enc.done {
		t.Fatal("encoder not done")
	}

	enc.Reset()
	if enc.done || enc.inLine || enc.afterCR || enc.termPos != 0 || enc.lineLen != 0 {
		t.Fatalf("Reset did not clear encoder: %+v", enc)
	}
}

func TestEncoderOneByteDestination(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{"empty message", "", ".\r\n"},
		{"leading dot", ".\r\n", "..\r\n.\r\n"},
		{"split terminator", "hello\r\n", "hello\r\n.\r\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var enc Encoder
			dst := make([]byte, 1)
			wire := make([]byte, 0, len(tt.want))
			srcPos := 0
			for {
				final := srcPos == len(tt.input)
				var src []byte
				if !final {
					src = []byte(tt.input[srcPos:])
				}

				consumed, written, err := enc.EncodeData(dst, src, final)
				if err != nil && !errors.Is(err, ErrBufferTooSmall) {
					t.Fatalf("EncodeData = (%d, %d, %v)", consumed, written, err)
				}

				srcPos += consumed
				wire = append(wire, dst[:written]...)
				if final && err == nil {
					break
				}
			}

			if string(wire) != tt.want {
				t.Fatalf("wire = %q, want %q", wire, tt.want)
			}

			if _, _, err := enc.EncodeData(dst, nil, true); !errors.Is(err, ErrDataComplete) {
				t.Fatalf("post-completion err = %v, want ErrDataComplete", err)
			}
		})
	}
}

func TestEncoderZeroDestination(t *testing.T) {
	var enc Encoder
	consumed, written, err := enc.EncodeData(nil, []byte("hello\r\n"), false)
	if !errors.Is(err, ErrBufferTooSmall) || consumed != 0 || written != 0 {
		t.Fatalf("content with nil dst = (%d, %d, %v), want (0, 0, ErrBufferTooSmall)", consumed, written, err)
	}

	consumed, written, err = enc.EncodeData(nil, nil, true)
	if !errors.Is(err, ErrBufferTooSmall) || consumed != 0 || written != 0 {
		t.Fatalf("terminator with nil dst = (%d, %d, %v), want (0, 0, ErrBufferTooSmall)", consumed, written, err)
	}

	enc.Reset()
	consumed, written, err = enc.EncodeData(nil, []byte("\n"), false)
	if !errors.Is(err, ErrInvalidSyntax) || consumed != 0 || written != 0 {
		t.Fatalf("malformed with nil dst = (%d, %d, %v), want (0, 0, ErrInvalidSyntax)", consumed, written, err)
	}
}

func TestEncoderCRLFSplitAcrossChunks(t *testing.T) {
	var enc Encoder
	dst := make([]byte, 32)
	consumed, written, err := enc.EncodeData(dst, []byte("abc\r"), false)
	if err != nil || consumed != 4 || written != 4 || string(dst[:written]) != "abc\r" {
		t.Fatalf("first chunk: (%d, %d, %v, %q)", consumed, written, err, dst[:written])
	}

	consumed, written, err = enc.EncodeData(dst, []byte("\ndef\r"), false)
	if err != nil || consumed != 5 || string(dst[:written]) != "\ndef\r" {
		t.Fatalf("second chunk: (%d, %d, %v, %q)", consumed, written, err, dst[:written])
	}

	consumed, written, err = enc.EncodeData(dst, []byte("\n"), true)
	if err != nil || consumed != 1 || string(dst[:written]) != "\n.\r\n" {
		t.Fatalf("final chunk: (%d, %d, %v, %q)", consumed, written, err, dst[:written])
	}
}

func TestEncoderErrors(t *testing.T) {
	tests := []struct {
		name    string
		input   string
		final   bool
		wantErr error
	}{
		{"bare lf", "abc\ndef\r\n", true, ErrInvalidSyntax},
		{"bare lf early", "\nabc\r\n", true, ErrInvalidSyntax},
		{"bare cr", "abc\rdef\r\n", true, ErrInvalidSyntax},
		{"dangling cr final", "abc\r", true, ErrInvalidSyntax},
		{"missing final crlf", "abc", true, ErrInvalidSyntax},
		{"too long line", string(bytes.Repeat([]byte("a"), 999)) + "\r\n", true, ErrLimitExceeded},
		{"too long dot line", "." + string(bytes.Repeat([]byte("a"), 998)) + "\r\n", true, ErrLimitExceeded},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var enc Encoder
			dst := make([]byte, 2048)
			_, _, err := enc.EncodeData(dst, []byte(tt.input), tt.final)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}

	// Max line accepted, including dot-stuffed line: 998 content octets + CRLF.
	line := bytes.Repeat([]byte("a"), 998)
	var enc Encoder
	dst := make([]byte, 2048)
	consumed, written, err := enc.EncodeData(dst, line, false)
	if err != nil || consumed != len(line) || written != len(line) {
		t.Fatalf("max line: (%d, %d, %v)", consumed, written, err)
	}

	consumed, written, err = enc.EncodeData(dst, []byte("\r\n"), true)
	if err != nil || consumed != 2 || written != 5 {
		t.Fatalf("max line terminator: (%d, %d, %v)", consumed, written, err)
	}

	dotLine := append([]byte("."), bytes.Repeat([]byte("a"), 997)...)
	enc.Reset()
	consumed, written, err = enc.EncodeData(make([]byte, 2048), dotLine, false)
	if err != nil || consumed != len(dotLine) || written != len(dotLine)+1 {
		t.Fatalf("max dot line: (%d, %d, %v)", consumed, written, err)
	}

	var nilEnc *Encoder
	_, _, err = nilEnc.EncodeData(nil, nil, false)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil encoder err = %v", err)
	}
}

func TestCommandLineLength(t *testing.T) {
	wire := []byte("MAIL FROM:<a@example.com> SIZE=10\r\n")
	var cmd CommandLine
	params := make([]Parameter, 2)
	consumed, err := testDecoder.DecodeCommandLine(wire, &cmd, params)
	if err != nil || consumed != len(wire) {
		t.Fatalf("DecodeCommandLine: (%d, %v)", consumed, err)
	}

	var n int
	n, err = testEncoder.CommandLineLength(&cmd)
	if err != nil || n != len(wire) {
		t.Fatalf("CommandLineLength = (%d, %v), want (%d, nil)", n, err, len(wire))
	}

	_, err = testEncoder.CommandLineLength(nil)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("testEncoder.CommandLineLength(nil) err = %v", err)
	}
}

func TestReplyLength(t *testing.T) {
	wire := []byte("250-first\r\n250 second\r\n")
	var reply Reply
	lines := make([]ReplyLine, 4)
	consumed, err := testDecoder.DecodeReply(wire, &reply, lines)
	if err != nil || consumed != len(wire) {
		t.Fatalf("DecodeReply: (%d, %v)", consumed, err)
	}

	var n int
	n, err = testEncoder.ReplyLength(&reply)
	if err != nil || n != len(wire) {
		t.Fatalf("ReplyLength = (%d, %v), want (%d, nil)", n, err, len(wire))
	}

	_, err = testEncoder.ReplyLength(nil)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("testEncoder.ReplyLength(nil) err = %v", err)
	}
}

func TestNewEncoder(t *testing.T) {
	enc := NewEncoder()
	if enc == nil {
		t.Fatal("NewEncoder returned nil")
	}

	cmd := CommandLine{Verb: CommandMAIL, Path: []byte("sender@example.com")}
	dst := make([]byte, MaxCommandLine)
	n, err := enc.EncodeCommandLine(dst, &cmd)
	if err != nil || n == 0 {
		t.Fatalf("EncodeCommandLine = (%d, %v)", n, err)
	}
}

func TestValidateDomainAndMailbox(t *testing.T) {
	enc := NewEncoder()

	domainCases := []struct {
		name    string
		domain  string
		wantErr error
	}{
		{"hostname", "mx.example.com", nil},
		{"single label", "localhost", nil},
		{"ipv4 literal", "[127.0.0.1]", nil},
		{"ipv6 literal", "[IPv6:::1]", nil},
		{"empty", "", ErrInvalidSyntax},
		{"empty label", "bad..example", ErrInvalidSyntax},
		{"leading hyphen", "-bad.example", ErrInvalidSyntax},
		{"too long", strings.Repeat("a", 256), ErrLimitExceeded},
		{"non ascii", "почта.рф", ErrUnsupported},
	}

	for _, tc := range domainCases {
		t.Run("domain/"+tc.name, func(t *testing.T) {
			if err := enc.ValidateDomain(tc.domain); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateDomain(%q) = %v, want %v", tc.domain, err, tc.wantErr)
			}
		})
	}

	mailboxCases := []struct {
		name    string
		mailbox string
		wantErr error
	}{
		{"plain", "user@example.com", nil},
		{"quoted local", `"user name"@example.com`, nil},
		{"ip literal", "user@[127.0.0.1]", nil},
		{"empty", "", ErrInvalidSyntax},
		{"no domain", "user", ErrInvalidSyntax},
		{"missing domain", "user@", ErrInvalidSyntax},
		{"missing local", "@example.com", ErrInvalidSyntax},
		{"local too long", strings.Repeat("a", 65) + "@example.com", ErrLimitExceeded},
		{"non ascii", "пользователь@example.com", ErrUnsupported},
	}

	for _, tc := range mailboxCases {
		t.Run("mailbox/"+tc.name, func(t *testing.T) {
			if err := enc.ValidateMailbox(tc.mailbox); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateMailbox(%q) = %v, want %v", tc.mailbox, err, tc.wantErr)
			}
		})
	}
}

func TestValidateProtocolValues(t *testing.T) {
	enc := NewEncoder()

	literalCases := []struct {
		name    string
		literal string
		wantErr error
	}{
		{"ipv4", "[127.0.0.1]", nil},
		{"ipv6", "[IPv6:::1]", nil},
		{"general", "[tag:value]", nil},
		{"missing brackets", "127.0.0.1", ErrInvalidSyntax},
		{"unmatched", "[127.0.0.1", ErrInvalidSyntax},
		{"empty", "[]", ErrInvalidSyntax},
		{"bad ipv4", "[127.0.0.999]", ErrInvalidSyntax},
		{"non ascii", "[127.0.0.1тест]", ErrUnsupported},
	}

	for _, tc := range literalCases {
		t.Run("literal/"+tc.name, func(t *testing.T) {
			if err := enc.ValidateAddressLiteral(tc.literal); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateAddressLiteral(%q) = %v, want %v", tc.literal, err, tc.wantErr)
			}
		})
	}

	argumentCases := []struct {
		name    string
		value   string
		wantErr error
	}{
		{"empty", "", nil},
		{"text", "user@example.com", nil},
		{"tab", "a\tb", nil},
		{"leading space", " value", ErrInvalidSyntax},
		{"crlf", "a\r\nb", ErrInvalidSyntax},
		{"control", "a\x01b", ErrInvalidSyntax},
		{"non ascii", "тест", ErrUnsupported},
	}

	for _, tc := range argumentCases {
		t.Run("argument/"+tc.name, func(t *testing.T) {
			if err := enc.ValidateCommandArgument(tc.value); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateCommandArgument(%q) = %v, want %v", tc.value, err, tc.wantErr)
			}
		})

		t.Run("reply/"+tc.name, func(t *testing.T) {
			want := tc.wantErr
			if tc.name == "leading space" {
				want = nil
			}

			if err := enc.ValidateReplyText(tc.value); !errors.Is(err, want) {
				t.Fatalf("ValidateReplyText(%q) = %v, want %v", tc.value, err, want)
			}
		})
	}

	bdatCases := []struct {
		name    string
		arg     string
		wantErr error
	}{
		{"size", "1024", nil},
		{"last", "1024 LAST", nil},
		{"lower last", "0 last", nil},
		{"empty", "", ErrInvalidSyntax},
		{"no digits", "LAST", ErrInvalidSyntax},
		{"too many digits", strings.Repeat("1", 21), ErrInvalidSyntax},
		{"bad suffix", "10 FIRST", ErrInvalidSyntax},
	}

	for _, tc := range bdatCases {
		t.Run("bdat/"+tc.name, func(t *testing.T) {
			if err := enc.ValidateBDATArgument(tc.arg); !errors.Is(err, tc.wantErr) {
				t.Fatalf("ValidateBDATArgument(%q) = %v, want %v", tc.arg, err, tc.wantErr)
			}
		})
	}

	codeCases := []struct {
		code    int
		wantErr error
	}{
		{200, nil},
		{250, nil},
		{354, nil},
		{554, nil},
		{199, ErrInvalidSyntax},
		{600, ErrInvalidSyntax},
		{260, ErrInvalidSyntax},
	}

	for _, tc := range codeCases {
		if err := enc.ValidateReplyCode(tc.code); !errors.Is(err, tc.wantErr) {
			t.Fatalf("ValidateReplyCode(%d) = %v, want %v", tc.code, err, tc.wantErr)
		}
	}
}

func TestSMTPUTF8Validation(t *testing.T) {
	enc := NewEncoder()

	if err := enc.ValidateDomain("почта.рф"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("strict ValidateDomain = %v, want ErrUnsupported", err)
	}

	if err := enc.ValidateMailbox("почта@пример.рф"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("strict ValidateMailbox = %v, want ErrUnsupported", err)
	}

	if err := enc.ValidateHeaderValue("Привет"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("strict ValidateHeaderValue = %v, want ErrUnsupported", err)
	}

	if err := enc.ValidateMessage(&Message{
		Recipients: []string{"r@example.com"},
		Subject:    "Привет",
	}); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("strict ValidateMessage = %v, want ErrUnsupported", err)
	}

	enc = NewEncoder(WithSMTPUTF8(true))

	if err := enc.ValidateDomain("почта.рф"); err != nil {
		t.Fatalf("UTF-8 ValidateDomain: %v", err)
	}

	if err := enc.ValidateMailbox("почта@пример.рф"); err != nil {
		t.Fatalf("UTF-8 ValidateMailbox: %v", err)
	}

	if err := enc.ValidateHeaderValue("Привет"); err != nil {
		t.Fatalf("UTF-8 ValidateHeaderValue: %v", err)
	}

	if err := enc.ValidateHeaderValue("bad\xff"); !errors.Is(err, ErrInvalidSyntax) {
		t.Fatalf("invalid UTF-8 ValidateHeaderValue = %v, want ErrInvalidSyntax", err)
	}

	msg := &Message{
		From:       "почта@пример.рф",
		Recipients: []string{"r@example.com"},
		Subject:    "Привет",
		Body:       []byte("тело"),
	}
	if err := enc.ValidateMessage(msg); err != nil {
		t.Fatalf("UTF-8 ValidateMessage: %v", err)
	}

	cmd := CommandLine{
		Verb:   CommandMAIL,
		Path:   []byte("почта@пример.рф"),
		Params: []Parameter{{Key: []byte("SMTPUTF8")}},
	}
	dst := make([]byte, MaxCommandLine)
	n, err := enc.EncodeCommandLine(dst, &cmd)
	if err != nil {
		t.Fatalf("EncodeCommandLine UTF-8: %v", err)
	}

	dec := NewDecoder()
	var decoded CommandLine
	params := make([]Parameter, 4)
	_, err = dec.DecodeCommandLine(dst[:n], &decoded, params)
	if !errors.Is(err, ErrUnsupported) {
		t.Fatalf("strict DecodeCommandLine = %v, want ErrUnsupported", err)
	}

	dec = NewDecoder(WithSMTPUTF8(true))
	consumed, err := dec.DecodeCommandLine(dst[:n], &decoded, params)
	if err != nil || consumed != n {
		t.Fatalf("UTF-8 DecodeCommandLine = (%d, %v), want %d", consumed, err, n)
	}

	if string(decoded.Path) != "почта@пример.рф" {
		t.Fatalf("decoded path = %q", decoded.Path)
	}

	enc.Reset()
	if err := enc.ValidateMailbox("почта@пример.рф"); err != nil {
		t.Fatalf("Reset lost SMTPUTF8 setting: %v", err)
	}
}

func TestAddressLiteralValidation(t *testing.T) {
	enc := NewEncoder()

	valid := []string{
		"[127.0.0.1]",
		"[IPv6:::1]",
		"[IPv6:2001:db8::1]",
		"[IPv6:1:2:3:4:5:6:7:8]",
		"[IPv6:::]",
		"[IPv6:1::]",
		"[IPv6:::ffff:192.0.2.128]",
		"[IPv6:2001:db8::192.0.2.1]",
		"[tag:value]",
		"[tag:x>y]",
		"[v1:foo]",
	}

	for _, domain := range valid {
		if err := enc.ValidateDomain(domain); err != nil {
			t.Fatalf("ValidateDomain(%q) = %v, want nil", domain, err)
		}

		if err := enc.ValidateAddressLiteral(domain); err != nil {
			t.Fatalf("ValidateAddressLiteral(%q) = %v, want nil", domain, err)
		}
	}

	invalid := []struct {
		domain  string
		wantErr error
	}{
		{"[IPv6:]", ErrInvalidSyntax},
		{"[IPv6:abcd]", ErrInvalidSyntax},
		{"[IPv6:1:2:3]", ErrInvalidSyntax},
		{"[IPv6:1::2::3]", ErrInvalidSyntax},
		{"[IPv6:::2::3]", ErrInvalidSyntax},
		{"[IPv6:1:2:3:4:5:6:7]", ErrInvalidSyntax},
		{"[IPv6:1:2:3:4:5:6:7:8:9]", ErrInvalidSyntax},
		{"[IPv6:1:2:3:4:5:6:7:8::]", ErrInvalidSyntax},
		{"[IPv6:1::2:3:4:5:6:7:8]", ErrInvalidSyntax},
		{"[IPv6:12345::1]", ErrInvalidSyntax},
		{"[IPv6:g::1]", ErrInvalidSyntax},
		{"[IPv6:1:2:3:4:5:6:192.168.0.256]", ErrInvalidSyntax},
		{"[IPv6:1:2:3:4:5:6:7:192.168.0.1]", ErrInvalidSyntax},
		{"[IPv6:1:2:3:4:5:6:7:8%eth0]", ErrInvalidSyntax},
		{"[v1.foo]", ErrInvalidSyntax},
		{"[v1.foo:bar]", ErrInvalidSyntax},
		{"[tag:a b]", ErrInvalidSyntax},
		{"[tag:a[b]", ErrInvalidSyntax},
		{"[tag:a\\b]", ErrInvalidSyntax},
		{"[tag:\xff]", ErrUnsupported},
		{"[IPv6:\xff::1]", ErrUnsupported},
	}

	for _, tc := range invalid {
		if err := enc.ValidateDomain(tc.domain); !errors.Is(err, tc.wantErr) {
			t.Fatalf("ValidateDomain(%q) = %v, want %v", tc.domain, err, tc.wantErr)
		}

		if err := enc.ValidateAddressLiteral(tc.domain); !errors.Is(err, tc.wantErr) {
			t.Fatalf("ValidateAddressLiteral(%q) = %v, want %v", tc.domain, err, tc.wantErr)
		}
	}

	if err := enc.ValidateMailbox("@a,@b:user@c"); !errors.Is(err, ErrInvalidSyntax) {
		t.Fatalf("source route ValidateMailbox = %v, want ErrInvalidSyntax", err)
	}

	if err := enc.ValidateMailbox("a@[tag:x>y]"); err != nil {
		t.Fatalf("ValidateMailbox address literal = %v", err)
	}

	cmd := CommandLine{Verb: CommandMAIL, Path: []byte("a@[tag:x>y]")}
	dst := make([]byte, MaxCommandLine)
	n, err := enc.EncodeCommandLine(dst, &cmd)
	if err != nil {
		t.Fatalf("EncodeCommandLine: %v", err)
	}

	if string(dst[:n]) != "MAIL FROM:<a@[tag:x>y]>\r\n" {
		t.Fatalf("encoded command = %q", dst[:n])
	}

	dec := NewDecoder()
	var decoded CommandLine
	params := make([]Parameter, 4)
	consumed, err := dec.DecodeCommandLine(dst[:n], &decoded, params)
	if err != nil || consumed != n || string(decoded.Path) != "a@[tag:x>y]" {
		t.Fatalf("DecodeCommandLine = (%d, %q, %v)", consumed, decoded.Path, err)
	}

	rcpt := []byte("RCPT TO:<a@[tag:x>y]>\r\n")
	consumed, err = dec.DecodeCommandLine(rcpt, &decoded, params)
	if err != nil || consumed != len(rcpt) || string(decoded.Path) != "a@[tag:x>y]" {
		t.Fatalf("DecodeCommandLine RCPT = (%d, %q, %v)", consumed, decoded.Path, err)
	}

	badEHLO := []byte("EHLO [IPv6:1:2:3]\r\n")
	if _, err := dec.DecodeCommandLine(badEHLO, &decoded, nil); !errors.Is(err, ErrInvalidSyntax) {
		t.Fatalf("DecodeCommandLine invalid IPv6 = %v, want ErrInvalidSyntax", err)
	}
}

func TestExportedCommandVarsDoNotBreakRecognition(t *testing.T) {
	original := CommandEHLO[0]
	t.Cleanup(func() {
		CommandEHLO[0] = original
	})
	CommandEHLO[0] = 'X'

	var dec Decoder
	var cmd CommandLine
	consumed, err := dec.DecodeCommandLine([]byte("EHLO example.com\r\n"), &cmd, nil)
	if err != nil || consumed != len("EHLO example.com\r\n") {
		t.Fatalf("DecodeCommandLine after mutating EHLO = (%d, %v)", consumed, err)
	}

	var enc Encoder
	encodeCmd := CommandLine{Verb: []byte("EHLO"), Argument: []byte("example.com")}
	dst := make([]byte, MaxCommandLine)
	n, err := enc.EncodeCommandLine(dst, &encodeCmd)
	if err != nil || string(dst[:n]) != "EHLO example.com\r\n" {
		t.Fatalf("EncodeCommandLine after mutating EHLO = (%d, %q, %v)", n, dst[:n], err)
	}
}

func TestRFC5321Compatibility(t *testing.T) {
	dec := NewDecoder()
	params := make([]Parameter, 4)
	var cmd CommandLine

	for _, wire := range []string{
		"RCPT TO:<Postmaster>\r\n",
		"RCPT TO:<postmaster>\r\n",
		"RCPT TO:<POSTMASTER>\r\n",
	} {
		consumed, err := dec.DecodeCommandLine([]byte(wire), &cmd, params)
		if err != nil || consumed != len(wire) {
			t.Fatalf("DecodeCommandLine(%q) = (%d, %v)", wire, consumed, err)
		}

		if len(cmd.Path) == 0 {
			t.Fatalf("DecodeCommandLine(%q) empty path", wire)
		}
	}

	if _, err := dec.DecodeCommandLine([]byte("MAIL FROM:<Postmaster>\r\n"), &cmd, params); !errors.Is(err, ErrInvalidSyntax) {
		t.Fatalf("MAIL Postmaster = %v, want ErrInvalidSyntax", err)
	}

	enc := NewEncoder()
	dst := make([]byte, MaxCommandLine)
	rcpt := CommandLine{Verb: CommandRCPT, Path: []byte("Postmaster")}
	n, err := enc.EncodeCommandLine(dst, &rcpt)
	if err != nil || string(dst[:n]) != "RCPT TO:<Postmaster>\r\n" {
		t.Fatalf("EncodeCommandLine RCPT Postmaster = (%d, %q, %v)", n, dst[:n], err)
	}

	mail := CommandLine{Verb: CommandMAIL, Path: []byte("Postmaster")}
	if _, err := enc.EncodeCommandLine(dst, &mail); !errors.Is(err, ErrInvalidSyntax) {
		t.Fatalf("EncodeCommandLine MAIL Postmaster = %v, want ErrInvalidSyntax", err)
	}
}
