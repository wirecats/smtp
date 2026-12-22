package smtp

import (
	"bytes"
	"errors"
	"math/rand"
	"slices"
	"testing"
)

func TestDecoder(t *testing.T) {
	tests := []struct {
		name     string
		wire     string
		want     string
		wantUsed int
	}{
		{"empty message", ".\r\n", "", 0},
		{"empty line message", "\r\n.\r\n", "\r\n", 0},
		{"single line", "hello\r\n.\r\n", "hello\r\n", 0},
		{"dot unstuff", "..hello\r\n.\r\n", ".hello\r\n", 0},
		{"dot only line", "..\r\n.\r\n", ".\r\n", 0},
		{"dot after line", "one\r\n..two\r\n.\r\n", "one\r\n.two\r\n", 0},
		{"dot inside", "a.b\r\n.\r\n", "a.b\r\n", 0},
		{"trailing next command", "hello\r\n.\r\nQUIT\r\n", "hello\r\n", 10},
		{"tab and high", "a\t \xff\r\n.\r\n", "a\t \xff\r\n", 0},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var dec Decoder
			dst := make([]byte, len(tt.want)+8)
			for i := range dst {
				dst[i] = 0xdd
			}

			wantUsed := tt.wantUsed
			if wantUsed == 0 {
				wantUsed = len(tt.wire)
			}

			consumed, written, done, err := dec.DecodeData(dst, []byte(tt.wire))
			if err != nil || !done || consumed != wantUsed {
				t.Fatalf("got (%d, %d, %v, %v), want used %d", consumed, written, done, err, wantUsed)
			}

			if string(dst[:written]) != tt.want {
				t.Fatalf("decoded = %q, want %q", dst[:written], tt.want)
			}

			for i := written; i < len(dst); i++ {
				if dst[i] != 0xdd {
					t.Fatalf("guard byte %d modified", i)
				}
			}

			var c, w int
			var d bool
			c, w, d, err = dec.DecodeData(dst, []byte("ignored"))
			if err != nil || !d || c != 0 || w != 0 {
				t.Fatalf("after done: (%d, %d, %v, %v)", c, w, d, err)
			}
		})
	}
}

func TestDecoderSplitAtEveryPoint(t *testing.T) {
	wires := []string{".\r\n", "..[]\r\n.\r\n", "a\r\n..b\r\n.\r\n", "a.b\r\n\r\n.\r\n"}
	wants := []string{"", ".[]\r\n", "a\r\n.b\r\n", "a.b\r\n\r\n"}
	for i, wire := range wires {
		for split := 0; split <= len(wire); split++ {
			var dec Decoder
			dst := make([]byte, 128)
			consumed1, written1, done1, err := dec.DecodeData(dst, []byte(wire[:split]))
			if err != nil {
				t.Fatalf("wire %q split %d first: %v", wire, split, err)
			}

			var consumed2, written2 int
			var done2 bool
			consumed2, written2, done2, err = dec.DecodeData(dst[written1:], []byte(wire[split:]))
			if err != nil {
				t.Fatalf("wire %q split %d second: %v", wire, split, err)
			}

			if !done1 && !done2 {
				t.Fatalf("wire %q split %d not done", wire, split)
			}

			if consumed1+consumed2 != len(wire) {
				t.Fatalf("wire %q split %d consumed %d + %d, want %d", wire, split, consumed1, consumed2, len(wire))
			}

			if got := string(dst[:written1+written2]); got != wants[i] {
				t.Fatalf("wire %q split %d: got %q, want %q", wire, split, got, wants[i])
			}
		}
	}
}

func TestDecoderOneByteChunksAndRetries(t *testing.T) {
	wire := []byte("first\r\n..dot line\r\nsecond\r\n.\r\nQUIT\r\n")
	want := "first\r\n.dot line\r\nsecond\r\n"

	// One input byte and one output byte at a time, with retries on capacity.
	var dec Decoder
	out := make([]byte, 0, len(want))
	srcPos := 0
	for srcPos < len(wire) {
		outBuf := make([]byte, 1)
		consumed, written, done, err := dec.DecodeData(outBuf, wire[srcPos:srcPos+1])
		if err != nil && !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("Decode error = %v", err)
		}

		srcPos += consumed
		out = append(out, outBuf[:written]...)
		if done {
			if srcPos != len(wire)-len("QUIT\r\n") {
				t.Fatalf("consumed %d bytes through terminator, want %d", srcPos, len(wire)-len("QUIT\r\n"))
			}

			break
		}
	}

	if string(out) != want {
		t.Fatalf("decoded = %q, want %q", out, want)
	}

	// One-byte capacity with a full buffer exercises many ErrBufferTooSmall paths.
	dec.Reset()
	dst := make([]byte, 1)
	pos := 0
	out = out[:0]
	for pos < len(wire) {
		consumed, written, done, err := dec.DecodeData(dst, wire[pos:])
		if err != nil && !errors.Is(err, ErrBufferTooSmall) {
			t.Fatalf("Decode error = %v", err)
		}

		if consumed == 0 && written == 0 && errors.Is(err, ErrBufferTooSmall) {
			t.Fatal("no progress with non-empty destination")
		}

		pos += consumed
		out = append(out, dst[:written]...)
		if done {
			break
		}
	}

	if string(out) != want {
		t.Fatalf("decoded with 1-byte dst = %q, want %q", out, want)
	}

	if dec.state != dataStateDone {
		t.Fatalf("state = %d, want done", dec.state)
	}

	dec.Reset()
	if dec.state != dataStateLineStart || dec.lineLen != 0 {
		t.Fatalf("Reset did not clear decoder: %+v", dec)
	}
}

func TestDecoderRandomChunks(t *testing.T) {
	msg := make([]byte, 0, 4096)
	rng := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		n := rng.Intn(30)
		if i%10 == 0 {
			msg = append(msg, '.')
		}

		for j := 0; j < n; j++ {
			b := byte('a' + rng.Intn(26))
			if j == 5 && i%7 == 0 {
				b = '.'
			}

			msg = append(msg, b)
		}

		msg = append(msg, '\r', '\n')
	}

	var enc Encoder
	wire := make([]byte, 0, len(msg)+200)
	tmp := make([]byte, 512)
	srcPos := 0
	for {
		final := srcPos == len(msg)
		var src []byte
		if !final {
			end := min(srcPos+17, len(msg))

			src = msg[srcPos:end]
		}

		consumed, written, done, err := enc.EncodeData(tmp, src, final)
		if err != nil {
			t.Fatalf("Encode: %v", err)
		}

		srcPos += consumed
		wire = append(wire, tmp[:written]...)
		if done {
			break
		}
	}

	var dec Decoder
	decoded := make([]byte, 0, len(msg))
	srcPos = 0
	for {
		chunk := rng.Intn(23)
		if chunk == 0 {
			chunk = 1
		}

		end := min(srcPos+chunk, len(wire))

		out := make([]byte, chunk+4)
		used := 0
		for {
			consumed, written, done, err := dec.DecodeData(out[used:], wire[srcPos:end])
			if errors.Is(err, ErrBufferTooSmall) {
				srcPos += consumed
				used += written
				// Grow output and retry the same remaining input.
				out = slices.Grow(out, 8)
				out = out[:len(out)+8]
				continue
			}

			if err != nil {
				t.Fatalf("Decode: %v", err)
			}

			srcPos += consumed
			used += written
			if done {
				if srcPos != len(wire) {
					t.Fatalf("did not consume all wire bytes: %d of %d", srcPos, len(wire))
				}

				decoded = append(decoded, out[:used]...)
				goto finished
			}

			decoded = append(decoded, out[:used]...)
			break
		}
	}

finished:
	if !bytes.Equal(decoded, msg) {
		t.Fatalf("round trip mismatch: got %d bytes, want %d", len(decoded), len(msg))
	}
}

func TestDecoderErrors(t *testing.T) {
	longLine := append(bytes.Repeat([]byte("a"), 998), '\r', '\n')
	tooLongLine := append(bytes.Repeat([]byte("a"), 999), '\r', '\n')

	tests := []struct {
		name    string
		wire    string
		wantErr error
	}{
		{"bare lf start", "\n.\r\n", ErrInvalidSyntax},
		{"bare lf line", "a\r\nb\n.\r\n", ErrInvalidSyntax},
		{"bare cr line", "a\rb\r\n", ErrInvalidSyntax},
		{"cr not lf", "\rX\r\n", ErrInvalidSyntax},
		{"dot malformed", ".x\r\n", ErrInvalidSyntax},
		{"dot lf", ".\n", ErrInvalidSyntax},
		{"dot cr not lf", ".\rX", ErrInvalidSyntax},
		{"line too long", string(tooLongLine) + ".\r\n", ErrLimitExceeded},
		{"stuffed line too long", ".." + string(bytes.Repeat([]byte("a"), 998)) + "\r\n.\r\n", ErrLimitExceeded},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var dec Decoder
			dst := make([]byte, 2048)
			_, _, _, err := dec.DecodeData(dst, []byte(tt.wire))
			if !errors.Is(err, tt.wantErr) {
				t.Fatalf("err = %v, want %v", err, tt.wantErr)
			}
		})
	}

	// Exactly 1000 octets per line including CRLF is accepted.
	var dec Decoder
	dst := make([]byte, len(longLine))
	consumed, written, done, err := dec.DecodeData(dst, longLine)
	if err != nil || done || consumed != len(longLine) || written != len(longLine) {
		t.Fatalf("max line: (%d, %d, %v, %v)", consumed, written, done, err)
	}

	consumed, written, done, err = dec.DecodeData(dst, []byte(".\r\n"))
	if err != nil || !done || consumed != 3 || written != 0 {
		t.Fatalf("terminator after max line: (%d, %d, %v, %v)", consumed, written, done, err)
	}

	// Stuffed line limit excludes the transparency-added dot.
	stuffed := append([]byte("."), bytes.Repeat([]byte("a"), 997)...)
	stuffed = append(stuffed, '\r', '\n')
	dec.Reset()
	dst = make([]byte, len(stuffed)+2)
	consumed, written, done, err = dec.DecodeData(dst, append([]byte("."), stuffed...))
	if err != nil || done || consumed != len(stuffed)+1 || written != len(stuffed) {
		t.Fatalf("max stuffed line: (%d, %d, %v, %v)", consumed, written, done, err)
	}

	var nilDec *Decoder
	_, _, _, err = nilDec.DecodeData(nil, nil)
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("nil decoder err = %v", err)
	}
}

func TestDecoderZeroDestinationProgress(t *testing.T) {
	var dec Decoder
	// Need output: zero destination returns ErrBufferTooSmall with no progress.
	consumed, written, done, err := dec.DecodeData(nil, []byte("a\r\n.\r\n"))
	if !errors.Is(err, ErrBufferTooSmall) || consumed != 0 || written != 0 || done {
		t.Fatalf("got (%d, %d, %v, %v)", consumed, written, done, err)
	}

	// CR is emitted immediately; LF then needs one byte of space.
	dst := make([]byte, 2)
	consumed, written, done, err = dec.DecodeData(dst, []byte("a\r"))
	if err != nil || consumed != 2 || written != 2 || done || string(dst[:2]) != "a\r" {
		t.Fatalf("first: (%d, %d, %v, %v, %q)", consumed, written, done, err, dst[:2])
	}

	consumed, written, done, err = dec.DecodeData(nil, []byte("\n"))
	if !errors.Is(err, ErrBufferTooSmall) || consumed != 0 || written != 0 || done {
		t.Fatalf("pending CR with nil dst: (%d, %d, %v, %v)", consumed, written, done, err)
	}

	consumed, written, done, err = dec.DecodeData(dst[:1], []byte("\n.\r\n"))
	if err != nil || !done || consumed != 4 || written != 1 || string(dst[:1]) != "\n" {
		t.Fatalf("finish: (%d, %d, %v, %v, %q)", consumed, written, done, err, dst[:1])
	}
}

func TestNewDecoder(t *testing.T) {
	dec := NewDecoder()
	if dec == nil {
		t.Fatal("NewDecoder returned nil")
	}

	var cmd Command
	consumed, err := dec.DecodeCommand([]byte("NOOP\r\n"), &cmd, nil)
	if err != nil || consumed != len("NOOP\r\n") {
		t.Fatalf("DecodeCommand = (%d, %v)", consumed, err)
	}
}
