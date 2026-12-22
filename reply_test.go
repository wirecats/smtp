package smtp

import (
	"bytes"
	"errors"
	"testing"
)

func TestDecodeReply(t *testing.T) {
	lines := make([]ReplyLine, 8)

	tests := []struct {
		name     string
		wire     string
		wantCode int
		wantText []string
		wantUsed int
	}{
		{"single", "250 OK\r\n", 250, []string{"OK"}, 0},
		{"single empty text", "250 \r\n", 250, []string{""}, 0},
		{"bare code", "250\r\n", 250, []string{""}, 0},
		{"multiline bare final", "250-first\r\n250\r\n", 250, []string{"first", ""}, 0},
		{"single tab text", "250 a\tb\r\n", 250, []string{"a\tb"}, 0},
		{"greeting", "220 mail.example ESMTP\r\n", 220, []string{"mail.example ESMTP"}, 0},
		{"data ready", "354 Start mail input\r\n", 354, []string{"Start mail input"}, 0},
		{"code 200", "200 ok\r\n", 200, []string{"ok"}, 0},
		{"code 559", "559 ok\r\n", 559, []string{"ok"}, 0},
		{"multiline", "250-first\r\n250-second\r\n250 third\r\n", 250, []string{"first", "second", "third"}, 0},
		{"multiline empty continuation", "250-\r\n250 done\r\n", 250, []string{"", "done"}, 0},
		{"pipelined suffix", "250 OK\r\n250 second\r\n", 250, []string{"OK"}, 8},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for i := range lines {
				lines[i] = ReplyLine{Code: 999, Text: []byte("stale")}
			}

			var reply Reply
			reply.Code = 999
			reply.Text = []byte("stale")
			reply.Lines = lines[:1]
			consumed, err := testDecoder.DecodeReply([]byte(tt.wire), &reply, lines)
			if err != nil {
				t.Fatalf("testDecoder.DecodeReply(%q) error = %v", tt.wire, err)
			}

			wantUsed := tt.wantUsed
			if wantUsed == 0 {
				wantUsed = len(tt.wire)
			}

			if consumed != wantUsed {
				t.Fatalf("consumed = %d, want %d", consumed, wantUsed)
			}

			if reply.Code != tt.wantCode {
				t.Fatalf("Code = %d, want %d", reply.Code, tt.wantCode)
			}

			if reply.Text != nil {
				t.Fatalf("Text = %q, want nil", reply.Text)
			}

			if len(reply.Lines) != len(tt.wantText) {
				t.Fatalf("len(Lines) = %d, want %d", len(reply.Lines), len(tt.wantText))
			}

			for i, want := range tt.wantText {
				if reply.Lines[i].Code != tt.wantCode {
					t.Fatalf("Lines[%d].Code = %d", i, reply.Lines[i].Code)
				}

				if string(reply.Lines[i].Text) != want {
					t.Fatalf("Lines[%d].Text = %q, want %q", i, reply.Lines[i].Text, want)
				}
			}

			for i := len(reply.Lines); i < len(lines); i++ {
				if lines[i].Code != 0 || lines[i].Text != nil {
					t.Fatalf("unused line descriptor %d not cleared: %+v", i, lines[i])
				}
			}
		})
	}
}

func TestDecodeReplySplitAtEveryPoint(t *testing.T) {
	wire := []byte("250-first line\r\n250-second line\r\n250 final\r\n")
	for split := 1; split < len(wire); split++ {
		var reply Reply
		lines := make([]ReplyLine, 4)
		consumed, err := testDecoder.DecodeReply(wire[:split], &reply, lines)
		if !errors.Is(err, ErrIncomplete) || consumed != 0 {
			// Splits inside the final line or between lines before final are incomplete;
			// splits after the complete reply (not possible here) would be success.
			t.Fatalf("split %d (%q): got (%d, %v), want (0, ErrIncomplete)", split, wire[:split], consumed, err)
		}

		if reply.Code != 0 || reply.Text != nil || reply.Lines != nil {
			t.Fatalf("split %d: reply not reset: %+v", split, reply)
		}

		for i := range lines {
			if lines[i].Code != 0 || lines[i].Text != nil {
				t.Fatalf("split %d: line %d not cleared: %+v", split, i, lines[i])
			}
		}
	}

	var reply Reply
	lines := make([]ReplyLine, 4)
	consumed, err := testDecoder.DecodeReply(wire, &reply, lines)
	if err != nil || consumed != len(wire) || len(reply.Lines) != 3 {
		t.Fatalf("full reply: (%d, %v, %d lines)", consumed, err, len(reply.Lines))
	}
}

func TestDecodeReplyErrors(t *testing.T) {
	longFinal := "250 " + string(bytes.Repeat([]byte("a"), 506)) + "\r\n"
	if len(longFinal) != MaxReplyLine {
		t.Fatalf("longFinal length = %d", len(longFinal))
	}

	tooLong := "250 " + string(bytes.Repeat([]byte("a"), 507)) + "\r\n"

	tests := []struct {
		name    string
		wire    string
		wantErr error
	}{
		{"empty", "", ErrIncomplete},
		{"partial line", "250 OK", ErrIncomplete},
		{"partial crlf", "250 OK\r", ErrIncomplete},
		{"partial continuation", "250-first\r\n", ErrIncomplete},
		{"bare lf", "250 OK\n", ErrInvalidSyntax},
		{"bare cr mid", "250 O\rK\r\n", ErrInvalidSyntax},
		{"blank line", "\r\n", ErrInvalidSyntax},
		{"too short bare code", "25\r\n", ErrInvalidSyntax},
		{"too short delimiter", "25 \r\n", ErrInvalidSyntax},
		{"non digit first", "A50 OK\r\n", ErrInvalidSyntax},
		{"non digit second", "2A0 OK\r\n", ErrInvalidSyntax},
		{"non digit third", "25A OK\r\n", ErrInvalidSyntax},
		{"code 199", "199 OK\r\n", ErrInvalidSyntax},
		{"code 600", "600 OK\r\n", ErrInvalidSyntax},
		{"code 599", "599 OK\r\n", ErrInvalidSyntax},
		{"code 560", "560 OK\r\n", ErrInvalidSyntax},
		{"missing delimiter", "250OK\r\n", ErrInvalidSyntax},
		{"bad delimiter", "250_OK\r\n", ErrInvalidSyntax},
		{"mismatched continuation", "250-first\r\n550 second\r\n", ErrInvalidSyntax},
		{"cr in text caught", "250 a\rb\r\n", ErrInvalidSyntax},
		{"control text", "250 \x01\r\n", ErrInvalidSyntax},
		{"del text", "250 \x7f\r\n", ErrInvalidSyntax},
		{"high text", "250 \xc3\xa9\r\n", ErrUnsupported},
		{"max line accepted", longFinal, nil},
		{"line too long incomplete", tooLong[:MaxReplyLine], ErrLimitExceeded},
		{"line too long complete", tooLong, ErrLimitExceeded},
		{"descriptor exhausted", "250-a\r\n250-b\r\n", ErrDescriptorExhausted},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			lineCount := 2
			if tt.name == "descriptor exhausted" {
				lineCount = 1
			}

			lines := make([]ReplyLine, lineCount)
			for i := range lines {
				lines[i] = ReplyLine{Code: 999, Text: []byte("stale")}
			}

			var reply Reply
			reply.Code = 999
			reply.Text = []byte("stale")
			reply.Lines = lines[:1]
			consumed, err := testDecoder.DecodeReply([]byte(tt.wire), &reply, lines)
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

			if reply.Code != 0 || reply.Text != nil || reply.Lines != nil {
				t.Fatalf("reply not reset: %+v", reply)
			}

			for i := range lines {
				if lines[i].Code != 0 || lines[i].Text != nil {
					t.Fatalf("line %d not cleared: %+v", i, lines[i])
				}
			}
		})
	}
}

func TestDecodeReplyNilDestination(t *testing.T) {
	consumed, err := testDecoder.DecodeReply([]byte("250 OK\r\n"), nil, nil)
	if !errors.Is(err, ErrInvalidArgument) || consumed != 0 {
		t.Fatalf("got (%d, %v)", consumed, err)
	}
}

func TestEncodeReply(t *testing.T) {
	tests := []struct {
		name  string
		reply Reply
		want  string
	}{
		{"single", Reply{Code: 250, Text: []byte("OK")}, "250 OK\r\n"},
		{"single empty", Reply{Code: 250}, "250 \r\n"},
		{"greeting", Reply{Code: 220, Text: []byte("mail.example ESMTP")}, "220 mail.example ESMTP\r\n"},
		{"code 200", Reply{Code: 200, Text: []byte("ok")}, "200 ok\r\n"},
		{"code 559", Reply{Code: 559, Text: []byte("ok")}, "559 ok\r\n"},
		{"one element lines", Reply{Code: 250, Lines: []ReplyLine{{Text: []byte("OK")}}}, "250 OK\r\n"},
		{"one element lines empty", Reply{Code: 250, Lines: []ReplyLine{{}}}, "250 \r\n"},
		{"multiline", Reply{Code: 250, Lines: []ReplyLine{
			{Text: []byte("first")},
			{Text: nil},
			{Text: []byte("third")},
		}}, "250-first\r\n250-\r\n250 third\r\n"},
		{"max line", Reply{Code: 250, Text: bytes.Repeat([]byte("a"), 506)}, "250 " + string(bytes.Repeat([]byte("a"), 506)) + "\r\n"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst := make([]byte, len(tt.want)+2)
			dst[len(tt.want)] = 0xaa
			dst[len(tt.want)+1] = 0xbb
			written, err := testEncoder.EncodeReply(dst, &tt.reply)
			if err != nil {
				t.Fatalf("EncodeReply error = %v", err)
			}

			if written != len(tt.want) || string(dst[:written]) != tt.want {
				t.Fatalf("got %q (%d), want %q", dst[:written], written, tt.want)
			}

			if dst[written] != 0xaa || dst[written+1] != 0xbb {
				t.Fatal("guard bytes overwritten")
			}

			exact := make([]byte, len(tt.want))
			written, err = testEncoder.EncodeReply(exact, &tt.reply)
			if err != nil || written != len(exact) || string(exact) != tt.want {
				t.Fatalf("exact capacity: (%d, %v, %q)", written, err, exact)
			}

			short := make([]byte, len(exact)-1)
			for i := range short {
				short[i] = 0xcc
			}

			written, err = testEncoder.EncodeReply(short, &tt.reply)
			if !errors.Is(err, ErrBufferTooSmall) || written != 0 {
				t.Fatalf("one byte short: (%d, %v)", written, err)
			}

			for i := range short {
				if short[i] != 0xcc {
					t.Fatalf("short buffer modified at %d", i)
				}
			}
		})
	}
}

func TestEncodeReplyErrors(t *testing.T) {
	tests := []struct {
		name    string
		reply   *Reply
		wantErr error
	}{
		{"nil", nil, ErrInvalidArgument},
		{"code low", &Reply{Code: 199}, ErrInvalidSyntax},
		{"code high", &Reply{Code: 600}, ErrInvalidSyntax},
		{"code bad middle", &Reply{Code: 599}, ErrInvalidSyntax},
		{"text cr", &Reply{Code: 250, Text: []byte("a\rb")}, ErrInvalidSyntax},
		{"text lf", &Reply{Code: 250, Text: []byte("a\nb")}, ErrInvalidSyntax},
		{"text control", &Reply{Code: 250, Text: []byte("a\x01b")}, ErrInvalidSyntax},
		{"text del", &Reply{Code: 250, Text: []byte("a\x7fb")}, ErrInvalidSyntax},
		{"text high", &Reply{Code: 250, Text: []byte("a\xc3\xa9b")}, ErrUnsupported},
		{"line too long", &Reply{Code: 250, Text: bytes.Repeat([]byte("a"), 507)}, ErrLimitExceeded},
		{"multiline line too long", &Reply{Code: 250, Lines: []ReplyLine{
			{Text: []byte("ok")},
			{Text: bytes.Repeat([]byte("a"), 507)},
		}}, ErrLimitExceeded},
		{"multiline bad text", &Reply{Code: 250, Lines: []ReplyLine{
			{Text: []byte("ok")},
			{Text: []byte("bad\r\n")},
		}}, ErrInvalidSyntax},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dst := make([]byte, 2048)
			written, err := testEncoder.EncodeReply(dst, tt.reply)
			if !errors.Is(err, tt.wantErr) || written != 0 {
				t.Fatalf("got (%d, %v), want (0, %v)", written, err, tt.wantErr)
			}
		})
	}
}

func TestReplyResetAndRoundTrip(t *testing.T) {
	fixtures := []string{
		"220 mail.example ESMTP\r\n",
		"250 OK\r\n",
		"250 \r\n",
		"250-first\r\n250-second\r\n250 final\r\n",
		"354 Start mail input\r\n",
		"550 5.1.1 User unknown\r\n",
	}

	var reply Reply
	lines := make([]ReplyLine, 8)

	for _, fixture := range fixtures {
		consumed, err := testDecoder.DecodeReply([]byte(fixture), &reply, lines)
		if err != nil || consumed != len(fixture) {
			t.Fatalf("decode %q: (%d, %v)", fixture, consumed, err)
		}

		dst := make([]byte, MaxReplyLine*4)
		var written int
		written, err = testEncoder.EncodeReply(dst, &reply)
		if err != nil {
			t.Fatalf("encode %q: %v", fixture, err)
		}

		if string(dst[:written]) != fixture {
			t.Fatalf("round trip %q -> %q", fixture, dst[:written])
		}
	}

	reply = Reply{}
	if reply.Code != 0 || reply.Text != nil || reply.Lines != nil {
		t.Fatalf("Reset did not clear reply: %+v", reply)
	}

	var line ReplyLine
	line.Code = 250
	line.Text = []byte("ok")
	line = ReplyLine{}
	if line.Code != 0 || line.Text != nil {
		t.Fatalf("Reset did not clear line: %+v", line)
	}
}
