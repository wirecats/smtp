package smtp_test

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/wirecats/smtp"
)

// TestRFC5321CommandAndReplyWireSyntax checks literal wire fixtures derived from
// RFC 5321 sections 3, 4.1, and 4.2
// (https://www.rfc-editor.org/rfc/rfc5321.html#section-3,
// https://www.rfc-editor.org/rfc/rfc5321.html#section-4.1,
// https://www.rfc-editor.org/rfc/rfc5321.html#section-4.2).
func TestRFC5321CommandAndReplyWireSyntax(t *testing.T) {
	commandFixtures := []struct {
		name     string
		wire     string
		verb     string
		argument string
		path     string
		params   []smtp.Parameter
	}{
		{
			name:     "EHLO domain",
			wire:     "EHLO example.com\r\n",
			verb:     "EHLO",
			argument: "example.com",
		},
		{
			name:     "EHLO IPv6 address literal",
			wire:     "EHLO [IPv6:2001:db8::1]\r\n",
			verb:     "EHLO",
			argument: "[IPv6:2001:db8::1]",
		},
		{
			name: "MAIL null reverse path",
			wire: "MAIL FROM:<>\r\n",
			verb: "MAIL",
		},
		{
			name: "MAIL ESMTP parameters",
			wire: "MAIL FROM:<sender@example.com> SIZE=3576 BODY=8BITMIME SMTPUTF8\r\n",
			verb: "MAIL",
			path: "sender@example.com",
			params: []smtp.Parameter{
				{Key: []byte("SIZE"), Value: []byte("3576"), HasValue: true},
				{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true},
				{Key: []byte("SMTPUTF8")},
			},
		},
		{
			name: "MAIL quoted local-part",
			wire: "MAIL FROM:<\"a b\"@example.com>\r\n",
			verb: "MAIL",
			path: "\"a b\"@example.com",
		},
		{
			name: "RCPT Postmaster",
			wire: "RCPT TO:<Postmaster>\r\n",
			verb: "RCPT",
			path: "Postmaster",
		},
		{
			name: "DATA",
			wire: "DATA\r\n",
			verb: "DATA",
		},
		{
			name: "RSET",
			wire: "RSET\r\n",
			verb: "RSET",
		},
		{
			name: "NOOP",
			wire: "NOOP\r\n",
			verb: "NOOP",
		},
		{
			name: "QUIT",
			wire: "QUIT\r\n",
			verb: "QUIT",
		},
		{
			name:     "private-use extension verb",
			wire:     "XFOO opaque argument\r\n",
			verb:     "XFOO",
			argument: "opaque argument",
		},
	}

	var dec smtp.Decoder
	var enc smtp.Encoder
	params := make([]smtp.Parameter, 8)
	dst := make([]byte, smtp.MaxCommandLine)

	for _, tc := range commandFixtures {
		t.Run("command/"+tc.name, func(t *testing.T) {
			var cmd smtp.CommandLine
			consumed, err := dec.DecodeCommandLine([]byte(tc.wire), &cmd, params)
			if err != nil || consumed != len(tc.wire) {
				t.Fatalf("DecodeCommandLine(%q) = (%d, %v), want (%d, nil)", tc.wire, consumed, err, len(tc.wire))
			}

			if string(cmd.Verb) != tc.verb || string(cmd.Argument) != tc.argument || string(cmd.Path) != tc.path {
				t.Fatalf("decoded command = {Verb:%q Argument:%q Path:%q}", cmd.Verb, cmd.Argument, cmd.Path)
			}

			if len(cmd.Params) != len(tc.params) {
				t.Fatalf("len(Params) = %d, want %d", len(cmd.Params), len(tc.params))
			}

			for i, want := range tc.params {
				got := cmd.Params[i]
				if !bytes.Equal(got.Key, want.Key) ||
					!bytes.Equal(got.Value, want.Value) ||
					got.HasValue != want.HasValue {
					t.Fatalf("Params[%d] = %+v, want %+v", i, got, want)
				}
			}

			written, err := enc.EncodeCommandLine(dst, &cmd)
			if err != nil || written != len(tc.wire) || string(dst[:written]) != tc.wire {
				t.Fatalf("EncodeCommandLine = (%d, %q, %v), want (%d, %q, nil)", written, dst[:written], err, len(tc.wire), tc.wire)
			}
		})
	}

	replyFixtures := []struct {
		name       string
		wire       string
		wantCode   int
		wantTexts  []string
		wantEncode string
	}{
		{
			name:       "greeting",
			wire:       "220 mail.example ESMTP\r\n",
			wantCode:   220,
			wantTexts:  []string{"mail.example ESMTP"},
			wantEncode: "220 mail.example ESMTP\r\n",
		},
		{
			name:       "multiline",
			wire:       "250-first\r\n250-second\r\n250 final\r\n",
			wantCode:   250,
			wantTexts:  []string{"first", "second", "final"},
			wantEncode: "250-first\r\n250-second\r\n250 final\r\n",
		},
		{
			name:       "bare code",
			wire:       "250\r\n",
			wantCode:   250,
			wantTexts:  []string{""},
			wantEncode: "250 \r\n",
		},
		{
			name:       "data ready",
			wire:       "354 Start mail input\r\n",
			wantCode:   354,
			wantTexts:  []string{"Start mail input"},
			wantEncode: "354 Start mail input\r\n",
		},
	}

	lines := make([]smtp.ReplyLine, 8)
	replyDst := make([]byte, 4*smtp.MaxReplyLine)

	for _, tc := range replyFixtures {
		t.Run("reply/"+tc.name, func(t *testing.T) {
			var reply smtp.Reply
			consumed, err := dec.DecodeReply([]byte(tc.wire), &reply, lines)
			if err != nil || consumed != len(tc.wire) {
				t.Fatalf("DecodeReply(%q) = (%d, %v), want (%d, nil)", tc.wire, consumed, err, len(tc.wire))
			}

			if reply.Code != tc.wantCode || len(reply.Lines) != len(tc.wantTexts) {
				t.Fatalf("decoded reply = {Code:%d Lines:%d}, want {%d %d}", reply.Code, len(reply.Lines), tc.wantCode, len(tc.wantTexts))
			}

			for i, want := range tc.wantTexts {
				if reply.Lines[i].Code != tc.wantCode || string(reply.Lines[i].Text) != want {
					t.Fatalf("Lines[%d] = %+v, want code %d text %q", i, reply.Lines[i], tc.wantCode, want)
				}
			}

			written, err := enc.EncodeReply(replyDst, &reply)
			if err != nil || written != len(tc.wantEncode) || string(replyDst[:written]) != tc.wantEncode {
				t.Fatalf("EncodeReply = (%d, %q, %v), want (%d, %q, nil)", written, replyDst[:written], err, len(tc.wantEncode), tc.wantEncode)
			}
		})
	}
}

// TestRFC5321WireLimits checks the fixed limits from RFC 5321 section 4.5.3.1
// (https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1).
func TestRFC5321WireLimits(t *testing.T) {
	limits := []struct {
		name string
		got  int
		want int
	}{
		{"command line", smtp.MaxCommandLine, 512},
		{"reply line", smtp.MaxReplyLine, 512},
		{"text line", smtp.MaxDataLine, 1000},
		{"path", smtp.MaxPathLength, 256},
		{"local-part", smtp.MaxLocalPart, 64},
		{"domain", smtp.MaxDomain, 255},
	}

	for _, tc := range limits {
		if tc.got != tc.want {
			t.Fatalf("%s limit = %d, want %d", tc.name, tc.got, tc.want)
		}
	}

	maxCommand := "NOOP " + strings.Repeat("a", 505) + "\r\n"
	tooLongCommand := "NOOP " + strings.Repeat("a", 506) + "\r\n"
	if len(maxCommand) != smtp.MaxCommandLine || len(tooLongCommand) != smtp.MaxCommandLine+1 {
		t.Fatalf("command fixture lengths = %d, %d", len(maxCommand), len(tooLongCommand))
	}

	var dec smtp.Decoder
	var cmd smtp.CommandLine
	consumed, err := dec.DecodeCommandLine([]byte(maxCommand), &cmd, nil)
	if err != nil || consumed != len(maxCommand) {
		t.Fatalf("max command = (%d, %v)", consumed, err)
	}

	if _, err = dec.DecodeCommandLine([]byte(tooLongCommand), &cmd, nil); !errors.Is(err, smtp.ErrLimitExceeded) {
		t.Fatalf("too-long command err = %v, want ErrLimitExceeded", err)
	}

	maxReply := "250 " + strings.Repeat("a", 506) + "\r\n"
	tooLongReply := "250 " + strings.Repeat("a", 507) + "\r\n"
	if len(maxReply) != smtp.MaxReplyLine || len(tooLongReply) != smtp.MaxReplyLine+1 {
		t.Fatalf("reply fixture lengths = %d, %d", len(maxReply), len(tooLongReply))
	}

	lines := make([]smtp.ReplyLine, 1)
	var reply smtp.Reply
	consumed, err = dec.DecodeReply([]byte(maxReply), &reply, lines)
	if err != nil || consumed != len(maxReply) {
		t.Fatalf("max reply = (%d, %v)", consumed, err)
	}

	if _, err = dec.DecodeReply([]byte(tooLongReply), &reply, lines); !errors.Is(err, smtp.ErrLimitExceeded) {
		t.Fatalf("too-long reply err = %v, want ErrLimitExceeded", err)
	}

	okLine := strings.Repeat("b", smtp.MaxDataLine-2) + "\r\n"
	tooLongLine := strings.Repeat("b", smtp.MaxDataLine-1) + "\r\n"
	var enc smtp.Encoder
	dst := make([]byte, 2*smtp.MaxDataLine)
	consumed, written, err := enc.EncodeData(dst, []byte(okLine), true)
	if err != nil || consumed != len(okLine) || written != len(okLine)+3 {
		t.Fatalf("max DATA line = (%d, %d, %v)", consumed, written, err)
	}

	enc.Reset()
	if _, _, err = enc.EncodeData(dst, []byte(tooLongLine), true); !errors.Is(err, smtp.ErrLimitExceeded) {
		t.Fatalf("too-long DATA line err = %v, want ErrLimitExceeded", err)
	}
}

// TestRFC5321DataTransparencyAndTrailingBytes checks dot-stuffing, terminator
// handling, fragmented DATA input, and bytes following the terminator per RFC
// 5321 sections 2.3.8, 4.5.2, and 4.5.3.1.6
// (https://www.rfc-editor.org/rfc/rfc5321.html#section-2.3.8,
// https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.2,
// https://www.rfc-editor.org/rfc/rfc5321.html#section-4.5.3.1.6).
func TestRFC5321DataTransparencyAndTrailingBytes(t *testing.T) {
	message := []byte(".first\r\n..second\r\nthird\r\n")
	wantWire := "..first\r\n...second\r\nthird\r\n.\r\n"
	trailing := []byte("QUIT\r\n")

	var enc smtp.Encoder
	encDst := make([]byte, 64)
	wire := make([]byte, 0, len(wantWire))
	srcPos := 0
	for {
		final := srcPos == len(message)
		var src []byte
		if !final {
			end := min(srcPos+3, len(message))

			src = message[srcPos:end]
		}

		consumed, written, err := enc.EncodeData(encDst, src, final)
		if err != nil {
			t.Fatalf("EncodeData = (%d, %d, %v)", consumed, written, err)
		}

		srcPos += consumed
		wire = append(wire, encDst[:written]...)
		if final {
			break
		}
	}

	if string(wire) != wantWire {
		t.Fatalf("encoded DATA = %q, want %q", wire, wantWire)
	}

	stream := append(append([]byte(nil), wire...), trailing...)
	var dec smtp.Decoder
	decDst := make([]byte, 64)
	consumed, written, done, err := dec.DecodeData(decDst, stream)
	if err != nil || !done || consumed != len(wire) || written != len(message) {
		t.Fatalf("DecodeData = (%d, %d, %v, %v), want consumed %d written %d done", consumed, written, done, err, len(wire), len(message))
	}

	if !bytes.Equal(decDst[:written], message) {
		t.Fatalf("decoded DATA = %q, want %q", decDst[:written], message)
	}

	if !bytes.Equal(stream[consumed:], trailing) {
		t.Fatalf("bytes after terminator = %q, want %q", stream[consumed:], trailing)
	}

	dec.Reset()
	var decoded []byte
	for pos := 0; pos < len(wire); {
		c, w, d, decodeErr := dec.DecodeData(decDst, wire[pos:pos+1])
		if decodeErr != nil {
			t.Fatalf("fragmented DecodeData at %d: %v", pos, decodeErr)
		}

		pos += c
		decoded = append(decoded, decDst[:w]...)
		if d {
			if pos != len(wire) {
				t.Fatalf("fragmented decode consumed %d of %d bytes", pos, len(wire))
			}

			break
		}
	}

	if !bytes.Equal(decoded, message) {
		t.Fatalf("fragmented decoded DATA = %q, want %q", decoded, message)
	}
}

// TestRFC3030BDATWireSyntax checks the BDAT command grammar from RFC 3030
// section 2 (https://www.rfc-editor.org/rfc/rfc3030.html#section-2).
func TestRFC3030BDATWireSyntax(t *testing.T) {
	valid := []struct {
		wire string
		arg  string
	}{
		{"BDAT 0\r\n", "0"},
		{"BDAT 1024 LAST\r\n", "1024 LAST"},
		{"BDAT 1024 last\r\n", "1024 last"},
	}

	var dec smtp.Decoder
	var enc smtp.Encoder
	params := make([]smtp.Parameter, 0)
	dst := make([]byte, smtp.MaxCommandLine)

	for _, tc := range valid {
		t.Run("valid/"+strings.TrimSpace(tc.wire), func(t *testing.T) {
			var cmd smtp.CommandLine
			consumed, err := dec.DecodeCommandLine([]byte(tc.wire), &cmd, params)
			if err != nil || consumed != len(tc.wire) {
				t.Fatalf("DecodeCommandLine(%q) = (%d, %v)", tc.wire, consumed, err)
			}

			if string(cmd.Verb) != "BDAT" || string(cmd.Argument) != tc.arg {
				t.Fatalf("decoded BDAT = {Verb:%q Argument:%q}, want Argument %q", cmd.Verb, cmd.Argument, tc.arg)
			}

			written, err := enc.EncodeCommandLine(dst, &cmd)
			if err != nil || string(dst[:written]) != tc.wire {
				t.Fatalf("EncodeCommandLine = (%d, %q, %v), want %q", written, dst[:written], err, tc.wire)
			}
		})
	}

	invalid := []string{
		"BDAT\r\n",
		"BDAT LAST\r\n",
		"BDAT -1\r\n",
		"BDAT 1 FIRST\r\n",
		"BDAT 1  LAST\r\n",
		"BDAT 1LAST\r\n",
		"BDAT 123456789012345678901\r\n",
	}

	for _, wire := range invalid {
		t.Run("invalid/"+strings.TrimSpace(wire), func(t *testing.T) {
			var cmd smtp.CommandLine
			if _, err := dec.DecodeCommandLine([]byte(wire), &cmd, params); !errors.Is(err, smtp.ErrInvalidSyntax) {
				t.Fatalf("DecodeCommandLine(%q) err = %v, want ErrInvalidSyntax", wire, err)
			}
		})
	}

	for _, arg := range []string{"", "LAST", "1 FIRST", "1  LAST", "123456789012345678901"} {
		cmd := smtp.CommandLine{Verb: smtp.CommandBDAT, Argument: []byte(arg)}
		if _, err := enc.EncodeCommandLine(dst, &cmd); !errors.Is(err, smtp.ErrInvalidSyntax) {
			t.Fatalf("EncodeCommandLine(BDAT %q) err = %v, want ErrInvalidSyntax", arg, err)
		}
	}
}

// TestRFC3461DSNParameterWireSyntax checks DSN parameter wire fixtures from RFC
// 3461 sections 4.1 through 4.4
// (https://www.rfc-editor.org/rfc/rfc3461.html#section-4.1,
// https://www.rfc-editor.org/rfc/rfc3461.html#section-4.2,
// https://www.rfc-editor.org/rfc/rfc3461.html#section-4.3,
// https://www.rfc-editor.org/rfc/rfc3461.html#section-4.4). The codec
// validates the generic ESMTP parameter grammar (including xtext characters);
// DSN semantics are outside the codec's scope.
func TestRFC3461DSNParameterWireSyntax(t *testing.T) {
	fixtures := []struct {
		name string
		wire string
		want []smtp.Parameter
	}{
		{
			name: "MAIL RET and ENVID xtext",
			wire: "MAIL FROM:<sender@example.com> RET=FULL ENVID=abc+20def\r\n",
			want: []smtp.Parameter{
				{Key: []byte("RET"), Value: []byte("FULL"), HasValue: true},
				{Key: []byte("ENVID"), Value: []byte("abc+20def"), HasValue: true},
			},
		},
		{
			name: "RCPT NOTIFY list and ORCPT xtext",
			wire: "RCPT TO:<rcpt@example.com> NOTIFY=FAILURE,DELAY ORCPT=rfc822;user+40example.com\r\n",
			want: []smtp.Parameter{
				{Key: []byte("NOTIFY"), Value: []byte("FAILURE,DELAY"), HasValue: true},
				{Key: []byte("ORCPT"), Value: []byte("rfc822;user+40example.com"), HasValue: true},
			},
		},
		{
			name: "RCPT NOTIFY NEVER",
			wire: "RCPT TO:<rcpt@example.com> NOTIFY=NEVER\r\n",
			want: []smtp.Parameter{
				{Key: []byte("NOTIFY"), Value: []byte("NEVER"), HasValue: true},
			},
		},
	}

	var dec smtp.Decoder
	var enc smtp.Encoder
	params := make([]smtp.Parameter, 8)
	dst := make([]byte, smtp.MaxCommandLine)

	for _, tc := range fixtures {
		t.Run(tc.name, func(t *testing.T) {
			var cmd smtp.CommandLine
			consumed, err := dec.DecodeCommandLine([]byte(tc.wire), &cmd, params)
			if err != nil || consumed != len(tc.wire) {
				t.Fatalf("DecodeCommandLine(%q) = (%d, %v)", tc.wire, consumed, err)
			}

			if len(cmd.Params) != len(tc.want) {
				t.Fatalf("len(Params) = %d, want %d", len(cmd.Params), len(tc.want))
			}

			for i, want := range tc.want {
				got := cmd.Params[i]
				if !bytes.Equal(got.Key, want.Key) ||
					!bytes.Equal(got.Value, want.Value) ||
					got.HasValue != want.HasValue {
					t.Fatalf("Params[%d] = %+v, want %+v", i, got, want)
				}
			}

			written, err := enc.EncodeCommandLine(dst, &cmd)
			if err != nil || string(dst[:written]) != tc.wire {
				t.Fatalf("EncodeCommandLine = (%d, %q, %v), want %q", written, dst[:written], err, tc.wire)
			}
		})
	}

	invalid := []string{
		"MAIL FROM:<sender@example.com> ENVID=\r\n",
		"MAIL FROM:<sender@example.com> ENVID=abc=def\r\n",
		"RCPT TO:<rcpt@example.com> NOTIFY=\r\n",
		"RCPT TO:<rcpt@example.com> ORCPT=rfc822;bad=value\r\n",
	}

	for _, wire := range invalid {
		var cmd smtp.CommandLine
		if _, err := dec.DecodeCommandLine([]byte(wire), &cmd, params); !errors.Is(err, smtp.ErrInvalidSyntax) {
			t.Fatalf("DecodeCommandLine(%q) err = %v, want ErrInvalidSyntax", wire, err)
		}
	}
}

// TestRFC6531SMTPUTF8WireSyntax checks the SMTPUTF8 MAIL parameter and UTF-8
// envelope syntax from RFC 6531 sections 3.1, 3.3, and 3.4
// (https://www.rfc-editor.org/rfc/rfc6531.html#section-3.1,
// https://www.rfc-editor.org/rfc/rfc6531.html#section-3.3,
// https://www.rfc-editor.org/rfc/rfc6531.html#section-3.4).
func TestRFC6531SMTPUTF8WireSyntax(t *testing.T) {
	const fixture = "MAIL FROM:<почта@пример.рф> SMTPUTF8\r\n"

	cmd := smtp.CommandLine{
		Verb: smtp.CommandMAIL,
		Path: []byte("почта@пример.рф"),
		Params: []smtp.Parameter{
			{Key: []byte("SMTPUTF8")},
		},
	}
	params := make([]smtp.Parameter, 2)
	dst := make([]byte, smtp.MaxCommandLine)

	var defaultEnc smtp.Encoder
	if _, err := defaultEnc.EncodeCommandLine(dst, &cmd); !errors.Is(err, smtp.ErrUnsupported) {
		t.Fatalf("default EncodeCommandLine err = %v, want ErrUnsupported", err)
	}

	var defaultDec smtp.Decoder
	var decoded smtp.CommandLine
	if _, err := defaultDec.DecodeCommandLine([]byte(fixture), &decoded, params); !errors.Is(err, smtp.ErrUnsupported) {
		t.Fatalf("default DecodeCommandLine err = %v, want ErrUnsupported", err)
	}

	enc := smtp.NewEncoder(smtp.WithSMTPUTF8(true))
	written, err := enc.EncodeCommandLine(dst, &cmd)
	if err != nil || string(dst[:written]) != fixture {
		t.Fatalf("UTF-8 EncodeCommandLine = (%d, %q, %v), want %q", written, dst[:written], err, fixture)
	}

	dec := smtp.NewDecoder(smtp.WithSMTPUTF8(true))
	consumed, err := dec.DecodeCommandLine([]byte(fixture), &decoded, params)
	if err != nil || consumed != len(fixture) {
		t.Fatalf("UTF-8 DecodeCommandLine = (%d, %v), want (%d, nil)", consumed, err, len(fixture))
	}

	if string(decoded.Verb) != "MAIL" ||
		string(decoded.Path) != "почта@пример.рф" ||
		len(decoded.Params) != 1 ||
		string(decoded.Params[0].Key) != "SMTPUTF8" ||
		decoded.Params[0].HasValue {
		t.Fatalf("decoded SMTPUTF8 command = %+v", decoded)
	}

	const asciiFixture = "MAIL FROM:<sender@example.com> SMTPUTF8\r\n"
	if _, err = defaultDec.DecodeCommandLine([]byte(asciiFixture), &decoded, params); err != nil {
		t.Fatalf("ASCII SMTPUTF8 parameter rejected: %v", err)
	}
}
