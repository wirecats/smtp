package smtp

import (
	"bytes"
	"errors"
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

			consumed, written, done, err := enc.EncodeData(dst, []byte(tt.input), true)
			if err != nil || !done || consumed != len(tt.input) {
				t.Fatalf("got (%d, %d, %v, %v)", consumed, written, done, err)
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
			var d bool
			c, w, d, err = enc.EncodeData(dst, []byte("ignored"), true)
			if err != nil || !d || c != 0 || w != 0 {
				t.Fatalf("after done: (%d, %d, %v, %v)", c, w, d, err)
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
			n1, w1, _, err := enc.EncodeData(dst, []byte(msg[:split]), false)
			if err != nil || n1 != split {
				t.Fatalf("msg %q split %d first: (%d, %d, %v)", msg, split, n1, w1, err)
			}

			var n2, w2 int
			var done bool
			n2, w2, done, err = enc.EncodeData(dst[w1:], []byte(msg[split:]), true)
			if err != nil || !done || n2 != len(msg)-split {
				t.Fatalf("msg %q split %d second: (%d, %d, %v, %v)", msg, split, n2, w2, done, err)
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

		consumed, written, done, err := enc.EncodeData(output, chunk, final)
		if err != nil && !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("Encode error = %v", err)
		}

		srcPos += consumed
		wire = append(wire, output[:written]...)
		if final {
			finalSent = true
		}

		if done {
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

func TestEncoderCRLFSplitAcrossChunks(t *testing.T) {
	var enc Encoder
	dst := make([]byte, 32)
	consumed, written, done, err := enc.EncodeData(dst, []byte("abc\r"), false)
	if err != nil || done || consumed != 4 || written != 4 || string(dst[:written]) != "abc\r" {
		t.Fatalf("first chunk: (%d, %d, %v, %v, %q)", consumed, written, done, err, dst[:written])
	}

	consumed, written, done, err = enc.EncodeData(dst, []byte("\ndef\r"), false)
	if err != nil || done || consumed != 5 || string(dst[:written]) != "\ndef\r" {
		t.Fatalf("second chunk: (%d, %d, %v, %v, %q)", consumed, written, done, err, dst[:written])
	}

	consumed, written, done, err = enc.EncodeData(dst, []byte("\n"), true)
	if err != nil || !done || consumed != 1 || string(dst[:written]) != "\n.\r\n" {
		t.Fatalf("final chunk: (%d, %d, %v, %v, %q)", consumed, written, done, err, dst[:written])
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
			_, _, _, err := enc.EncodeData(dst, []byte(tt.input), tt.final)
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}

	// Max line accepted, including dot-stuffed line: 998 content octets + CRLF.
	line := bytes.Repeat([]byte("a"), 998)
	var enc Encoder
	dst := make([]byte, 2048)
	consumed, written, done, err := enc.EncodeData(dst, line, false)
	if err != nil || consumed != len(line) || written != len(line) || done {
		t.Fatalf("max line: (%d, %d, %v, %v)", consumed, written, done, err)
	}

	consumed, written, done, err = enc.EncodeData(dst, []byte("\r\n"), true)
	if err != nil || !done || consumed != 2 || written != 5 {
		t.Fatalf("max line terminator: (%d, %d, %v, %v)", consumed, written, done, err)
	}

	dotLine := append([]byte("."), bytes.Repeat([]byte("a"), 997)...)
	enc.Reset()
	consumed, written, done, err = enc.EncodeData(make([]byte, 2048), dotLine, false)
	if err != nil || done || consumed != len(dotLine) || written != len(dotLine)+1 {
		t.Fatalf("max dot line: (%d, %d, %v, %v)", consumed, written, done, err)
	}

	var nilEnc *Encoder
	_, _, _, err = nilEnc.EncodeData(nil, nil, false)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil encoder err = %v", err)
	}
}

func TestCommandLength(t *testing.T) {
	wire := []byte("MAIL FROM:<a@example.com> SIZE=10\r\n")
	var cmd Command
	params := make([]Parameter, 2)
	consumed, err := testDecoder.DecodeCommand(wire, &cmd, params)
	if err != nil || consumed != len(wire) {
		t.Fatalf("DecodeCommand: (%d, %v)", consumed, err)
	}

	var n int
	n, err = testEncoder.CommandLength(&cmd)
	if err != nil || n != len(wire) {
		t.Fatalf("CommandLength = (%d, %v), want (%d, nil)", n, err, len(wire))
	}

	_, err = testEncoder.CommandLength(nil)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("testEncoder.CommandLength(nil) err = %v", err)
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
