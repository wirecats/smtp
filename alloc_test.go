package smtp

import (
	"bytes"
	"testing"
)

const allocSeriesCalls = 512

var (
	allocInt     int
	errAllocSink error
	allocBool    bool
)

func runAllocSeries(f func()) float64 {
	return testing.AllocsPerRun(1, func() {
		for range allocSeriesCalls {
			f()
		}
	})
}

func TestZeroAllocationsDecodeCommandLine(t *testing.T) {
	params := make([]Parameter, 4)
	var cmd CommandLine
	cmdPtr := &cmd
	var consumed int
	var err error

	fixtures := []struct {
		name string
		src  []byte
	}{
		{"typical", []byte("MAIL FROM:<\"a b\"@example.com> SIZE=12345 SMTPUTF8 BODY=8BITMIME\r\n")},
		{"max line", []byte("NOOP " + string(bytes.Repeat([]byte("a"), 505)) + "\r\n")},
		{"malformed", []byte("MAIL FROM:<bad> BAD=\r\n")},
		{"incomplete", []byte("MAIL FROM:<a@b> SI")},
		{"descriptor exhausted", []byte("MAIL FROM:<a@b> A=1 B=2 C=3 D=4 E=5\r\n")},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			allocs := runAllocSeries(func() {
				consumed, err = testDecoder.DecodeCommandLine(fx.src, cmdPtr, params)
			})
			if allocs != 0 {
				t.Fatalf("DecodeCommandLine allocs = %v, want 0", allocs)
			}

			allocInt = consumed
			errAllocSink = err
		})
	}
}

func TestZeroAllocationsEncodeCommandLine(t *testing.T) {
	longArg := bytes.Repeat([]byte("a"), 505)
	cmd := CommandLine{
		Verb: []byte("MAIL"),
		Path: []byte("\"a b\"@example.com"),
		Params: []Parameter{
			{Key: []byte("SIZE"), Value: []byte("12345"), HasValue: true},
			{Key: []byte("SMTPUTF8")},
			{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true},
		},
	}
	maxCmd := CommandLine{Verb: []byte("NOOP"), Argument: longArg}
	malformed := CommandLine{Verb: []byte("MAIL"), Path: []byte("bad")}
	dst := make([]byte, MaxCommandLine)
	small := make([]byte, 4)
	cmdPtr := &cmd
	maxPtr := &maxCmd
	malformedPtr := &malformed
	var written int
	var err error

	fixtures := []struct {
		name string
		cmd  *CommandLine
		dst  []byte
	}{
		{"multiple params", cmdPtr, dst},
		{"max command", maxPtr, dst},
		{"insufficient capacity", cmdPtr, small},
		{"malformed", malformedPtr, dst},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			allocs := runAllocSeries(func() {
				written, err = testEncoder.EncodeCommandLine(fx.dst, fx.cmd)
			})
			if allocs != 0 {
				t.Fatalf("EncodeCommandLine allocs = %v, want 0", allocs)
			}

			allocInt = written
			errAllocSink = err
		})
	}
}

func TestZeroAllocationsDecodeReply(t *testing.T) {
	lines := make([]ReplyLine, 8)
	var reply Reply
	replyPtr := &reply
	var consumed int
	var err error

	longLine := "250 " + string(bytes.Repeat([]byte("a"), 506)) + "\r\n"
	fixtures := []struct {
		name string
		src  []byte
	}{
		{"single", []byte("250 OK\r\n")},
		{"multiline near limit", []byte("250-" + string(bytes.Repeat([]byte("a"), 506)) + "\r\n250 final\r\n")},
		{"single near limit", []byte(longLine)},
		{"malformed", []byte("250-bad\r\n550 inconsistent\r\n")},
		{"incomplete", []byte("250-first\r\n250 inc")},
		{"descriptor exhausted", []byte("250-a\r\n250-b\r\n250-c\r\n")},
	}

	// Descriptor exhaustion needs a slice with only two entries.
	smallLines := make([]ReplyLine, 2)

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			targetLines := lines
			if fx.name == "descriptor exhausted" {
				targetLines = smallLines
			}

			allocs := runAllocSeries(func() {
				consumed, err = testDecoder.DecodeReply(fx.src, replyPtr, targetLines)
			})
			if allocs != 0 {
				t.Fatalf("DecodeReply allocs = %v, want 0", allocs)
			}

			allocInt = consumed
			errAllocSink = err
		})
	}
}

func TestZeroAllocationsEncodeReply(t *testing.T) {
	single := Reply{Code: 250, Text: []byte("OK")}
	multi := Reply{Code: 250, Lines: []ReplyLine{
		{Text: []byte("first line")},
		{Text: []byte("second line")},
		{Text: bytes.Repeat([]byte("x"), 506)},
	}}
	malformed := Reply{Code: 250, Text: []byte("bad\r\ntext")}
	dst := make([]byte, MaxReplyLine*4)
	small := make([]byte, 4)
	var written int
	var err error

	fixtures := []struct {
		name  string
		reply *Reply
		dst   []byte
	}{
		{"single", &single, dst},
		{"multiline near limit", &multi, dst},
		{"insufficient capacity", &single, small},
		{"malformed", &malformed, dst},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			allocs := runAllocSeries(func() {
				written, err = testEncoder.EncodeReply(fx.dst, fx.reply)
			})
			if allocs != 0 {
				t.Fatalf("EncodeReply allocs = %v, want 0", allocs)
			}

			allocInt = written
			errAllocSink = err
		})
	}
}

func TestZeroAllocationsData(t *testing.T) {
	msg := []byte("first line\r\n.second line\r\n..third line\r\n\r\nlast\r\n")
	var wire bytes.Buffer
	var enc Encoder
	tmp := make([]byte, 64)
	pos := 0
	for {
		final := pos == len(msg)
		var src []byte
		if !final {
			end := min(pos+5, len(msg))

			src = msg[pos:end]
		}

		consumed, written, err := enc.EncodeData(tmp, src, final)
		if err != nil {
			t.Fatalf("setup Encode: %v", err)
		}

		pos += consumed
		wire.Write(tmp[:written])
		if final {
			break
		}
	}

	wireBytes := wire.Bytes()
	dst := make([]byte, 64)

	t.Run("encode fragmented", func(t *testing.T) {
		var enc Encoder
		var consumed, written int
		var err error

		allocs := runAllocSeries(func() {
			enc.Reset()
			srcPos := 0
			for {
				final := srcPos == len(msg)
				var src []byte
				if !final {
					end := min(srcPos+5, len(msg))

					src = msg[srcPos:end]
				}

				consumed, written, err = enc.EncodeData(dst, src, final)
				if err != nil {
					return
				}

				srcPos += consumed
				if final {
					break
				}
			}
		})
		if allocs != 0 {
			t.Fatalf("Encoder.Encode allocs = %v, want 0", allocs)
		}

		allocInt = consumed + written
		errAllocSink = err
	})

	t.Run("decode fragmented", func(t *testing.T) {
		var dec Decoder
		var consumed, written int
		var done bool
		var err error

		allocs := runAllocSeries(func() {
			dec.Reset()
			srcPos := 0
			for srcPos < len(wireBytes) {
				end := min(srcPos+3, len(wireBytes))

				consumed, written, done, err = dec.DecodeData(dst, wireBytes[srcPos:end])
				if err != nil {
					return
				}

				srcPos += consumed
				if done {
					break
				}
			}
		})
		if allocs != 0 {
			t.Fatalf("Decoder.Decode allocs = %v, want 0", allocs)
		}

		allocInt = consumed + written
		allocBool = done
		errAllocSink = err
	})

	t.Run("encode insufficient capacity", func(t *testing.T) {
		var enc Encoder
		var consumed, written int
		var err error

		allocs := runAllocSeries(func() {
			enc.Reset()
			consumed, written, err = enc.EncodeData(nil, msg, false)
		})
		if allocs != 0 {
			t.Fatalf("Encoder insufficient allocs = %v, want 0", allocs)
		}

		allocInt = consumed + written
		errAllocSink = err
	})

	t.Run("encode malformed", func(t *testing.T) {
		bad := []byte("line\n")
		var enc Encoder
		var consumed, written int
		var err error

		allocs := runAllocSeries(func() {
			enc.Reset()
			consumed, written, err = enc.EncodeData(dst, bad, true)
		})
		if allocs != 0 {
			t.Fatalf("Encoder malformed allocs = %v, want 0", allocs)
		}

		allocInt = consumed + written
		errAllocSink = err
	})

	t.Run("decode insufficient capacity", func(t *testing.T) {
		var dec Decoder
		var consumed, written int
		var done bool
		var err error

		allocs := runAllocSeries(func() {
			dec.Reset()
			consumed, written, done, err = dec.DecodeData(nil, wireBytes)
		})
		if allocs != 0 {
			t.Fatalf("Decoder insufficient allocs = %v, want 0", allocs)
		}

		allocInt = consumed + written
		allocBool = done
		errAllocSink = err
	})

	t.Run("decode malformed", func(t *testing.T) {
		bad := []byte("line\rX\r\n")
		var dec Decoder
		var consumed, written int
		var done bool
		var err error

		allocs := runAllocSeries(func() {
			dec.Reset()
			consumed, written, done, err = dec.DecodeData(dst, bad)
		})
		if allocs != 0 {
			t.Fatalf("Decoder malformed allocs = %v, want 0", allocs)
		}

		allocInt = consumed + written
		allocBool = done
		errAllocSink = err
	})

	t.Run("reset", func(t *testing.T) {
		var enc Encoder
		var dec Decoder
		allocs := runAllocSeries(func() {
			enc.Reset()
			dec.Reset()
		})
		if allocs != 0 {
			t.Fatalf("Data reset allocs = %v, want 0", allocs)
		}
	})
}

func TestZeroAllocationsMessageEncode(t *testing.T) {
	msg := Message{
		From:       "sender@example.com",
		Recipients: []string{"one@example.com", "two@example.com"},
		Subject:    "Test message",
		Headers:    []Header{{Name: "X-Test", Value: "value"}},
		Body:       []byte("Line 1\nLine 2\r\nLine 3\r"),
	}
	dst := make([]byte, 512)
	var written int
	var err error

	allocs := runAllocSeries(func() {
		written, err = testEncoder.EncodeMessage(dst, &msg)
	})
	if allocs != 0 {
		t.Fatalf("EncodeMessage allocs = %v, want 0", allocs)
	}

	if err != nil || written == 0 {
		t.Fatalf("EncodeMessage result: (%d, %v)", written, err)
	}

	allocInt = written
	errAllocSink = err
}

func TestZeroAllocationsValidator(t *testing.T) {
	validator := NewValidator()
	msg := Message{
		From:       "sender@example.com",
		Recipients: []string{"one@example.com", "two@example.com"},
		Subject:    "Test message",
		Headers:    []Header{{Name: "X-Test", Value: "value"}},
		Body:       []byte("Line 1\r\nLine 2\r\n"),
	}

	fixtures := []struct {
		name     string
		validate func() error
	}{
		{"message", func() error { return validator.ValidateMessage(&msg) }},
		{"mailbox", func() error { return validator.ValidateMailbox("sender@example.com") }},
		{"domain", func() error { return validator.ValidateDomain("example.com") }},
		{"header name", func() error { return validator.ValidateHeaderName("X-Test") }},
		{"header value", func() error { return validator.ValidateHeaderValue("value") }},
		{"address literal", func() error { return validator.ValidateAddressLiteral("[127.0.0.1]") }},
		{"command argument", func() error { return validator.ValidateCommandArgument("argument") }},
		{"reply text", func() error { return validator.ValidateReplyText("reply text") }},
		{"bdat argument", func() error { return validator.ValidateBDATArgument("10 LAST") }},
		{"reply code", func() error { return validator.ValidateReplyCode(250) }},
		{"malformed mailbox", func() error { return validator.ValidateMailbox("bad") }},
	}

	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			var err error
			allocs := runAllocSeries(func() {
				err = fx.validate()
			})
			if allocs != 0 {
				t.Fatalf("Validator allocs = %v, want 0", allocs)
			}

			errAllocSink = err
		})
	}
}
