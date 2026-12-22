package smtp

import (
	"bytes"
	"errors"
	"net"
	"testing"
	"time"
)

func TestAuditBytes(t *testing.T) {
	inputs := [][]byte{
		[]byte("short key=value"),
		[]byte("длинный\rключ=значение"),
		bytes.Repeat([]byte("a"), 4096),
	}

	var idx int
	var left, right []byte
	var found bool
	var equal bool

	for _, input := range inputs {
		equalCopy := bytes.Clone(input)
		t.Run("LastIndexByte", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				idx = bytes.LastIndexByte(input, '@')
			})
			if allocs != 0 {
				t.Fatalf("LastIndexByte allocs = %v, want 0", allocs)
			}

			allocInt = idx
		})

		t.Run("Cut", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				left, right, found = bytes.Cut(input, []byte("="))
			})
			if allocs != 0 {
				t.Fatalf("Cut allocs = %v, want 0", allocs)
			}

			allocInt = len(left) + len(right)
			allocBool = found
		})

		t.Run("IndexByte", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				idx = bytes.IndexByte(input, '\r')
			})
			if allocs != 0 {
				t.Fatalf("IndexByte allocs = %v, want 0", allocs)
			}

			allocInt = idx
		})

		t.Run("Equal", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				equal = bytes.Equal(input, equalCopy)
			})
			if allocs != 0 {
				t.Fatalf("Equal allocs = %v, want 0", allocs)
			}

			allocBool = equal
		})
	}
}

func TestAuditDecode(t *testing.T) {
	params := make([]Parameter, 8)
	var cmd CommandLine

	fixtures := []struct {
		name      string
		src       []byte
		wantErr   error
		wantUsed  bool
		checkPath bool
	}{
		{"mail typical", []byte("MAIL FROM:<\"a b\"@example.com> SIZE=12345 SMTPUTF8 BODY=8BITMIME\r\n"), nil, true, true},
		{"rcpt postmaster", []byte("RCPT TO:<Postmaster>\r\n"), nil, true, true},
		{"noop", []byte("NOOP\r\n"), nil, true, false},
		{"malformed param", []byte("MAIL FROM:<a@b> SIZE=\r\n"), ErrInvalidSyntax, false, false},
		{"non ascii param", []byte("MAIL FROM:<a@b> X=\xff\r\n"), ErrUnsupported, false, false},
		{"incomplete", []byte("MAIL FROM:<a@b> SI"), ErrIncomplete, false, false},
		{"descriptor exhausted", []byte("MAIL FROM:<a@b> A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9\r\n"), ErrDescriptorExhausted, false, false},
	}

	var consumed int
	var err error
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			allocs := runAllocSeries(func() {
				consumed, err = testDecoder.DecodeCommandLine(fx.src, &cmd, params)
			})
			if allocs != 0 {
				t.Fatalf("DecodeCommandLine allocs = %v, want 0", allocs)
			}

			if !errors.Is(err, fx.wantErr) {
				t.Fatalf("DecodeCommandLine err = %v, want %v", err, fx.wantErr)
			}

			if fx.wantUsed {
				if consumed != len(fx.src) {
					t.Fatalf("consumed = %d, want %d", consumed, len(fx.src))
				}
			} else if consumed != 0 {
				t.Fatalf("consumed = %d, want 0", consumed)
			}

			if fx.checkPath {
				pathIdx := bytes.Index(fx.src[:consumed], cmd.Path)
				if pathIdx < 0 || len(cmd.Path) == 0 || &cmd.Path[0] != &fx.src[pathIdx] {
					t.Fatalf("CommandLine.Path does not alias input")
				}
			}
		})
	}
}

type auditCaptureConn struct {
	replies []byte
	pos     int
	out     []byte
	outLen  int
}

func (c *auditCaptureConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.replies) {
		c.pos = 0
	}

	n := copy(p, c.replies[c.pos:])
	c.pos += n
	return n, nil
}

func (c *auditCaptureConn) Write(p []byte) (int, error) {
	if c.outLen+len(p) > len(c.out) {
		return 0, errors.New("audit capture buffer overflow")
	}

	copy(c.out[c.outLen:], p)
	c.outLen += len(p)
	return len(p), nil
}

func (*auditCaptureConn) Close() error                     { return nil }
func (*auditCaptureConn) LocalAddr() net.Addr              { return bufferTestAddr{} }
func (*auditCaptureConn) RemoteAddr() net.Addr             { return bufferTestAddr{} }
func (*auditCaptureConn) SetDeadline(time.Time) error      { return nil }
func (*auditCaptureConn) SetReadDeadline(time.Time) error  { return nil }
func (*auditCaptureConn) SetWriteDeadline(time.Time) error { return nil }

func TestAuditWire(t *testing.T) {
	okLine := bytes.Repeat([]byte("a"), 998)
	body := append([]byte(".leading dot\r\n..two dots\r\n"), okLine...)
	body = append(body, '\r', '\n')
	body = append(body, bytes.Repeat([]byte("buffered line\r\n"), 300)...)

	msg := &Message{
		From:       "a@example.com",
		Recipients: []string{"r@example.com"},
		Subject:    "audit",
		Body:       body,
	}

	length, err := testEncoder.MessageLength(msg)
	if err != nil {
		t.Fatalf("MessageLength: %v", err)
	}

	encodedMsg := make([]byte, length)
	if _, err = testEncoder.EncodeMessage(encodedMsg, msg); err != nil {
		t.Fatalf("EncodeMessage: %v", err)
	}

	var enc Encoder
	dataWire := make([]byte, len(encodedMsg)*2+32)
	_, dataLen, _, err := enc.EncodeData(dataWire, encodedMsg, true)
	if err != nil {
		t.Fatalf("EncodeData: %v", err)
	}

	dataWire = dataWire[:dataLen]

	expected := make([]byte, 0, MaxCommandLine*3+len(dataWire))
	cmdBuf := make([]byte, MaxCommandLine)
	for _, cmd := range []*CommandLine{
		{Verb: CommandMAIL, Path: []byte("a@example.com")},
		{Verb: CommandRCPT, Path: []byte("r@example.com")},
		{Verb: CommandDATA},
	} {
		n, cmdErr := testEncoder.EncodeCommandLine(cmdBuf, cmd)
		if cmdErr != nil {
			t.Fatalf("EncodeCommandLine: %v", cmdErr)
		}

		expected = append(expected, cmdBuf[:n]...)
	}

	expected = append(expected, dataWire...)

	replies := []byte("250 ok\r\n250 ok\r\n354 go\r\n250 ok\r\n")
	conn := &auditCaptureConn{
		replies: replies,
		out:     make([]byte, len(expected)),
	}
	client := NewClient(conn)

	allocs := runAllocSeries(func() {
		conn.pos = 0
		conn.outLen = 0
		client.inStart = 0
		client.inEnd = 0
		if sendErr := client.SendMessage(msg); sendErr != nil {
			err = sendErr
			return
		}
		err = nil
	})

	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	if allocs != 0 {
		t.Fatalf("SendMessage wire allocs = %v, want 0", allocs)
	}

	if !bytes.Equal(conn.out[:conn.outLen], expected) {
		t.Fatalf("SendMessage wire mismatch: got %d bytes, want %d", conn.outLen, len(expected))
	}

	tooLong := &Message{
		From:       "a@example.com",
		Recipients: []string{"r@example.com"},
		Body:       append(bytes.Repeat([]byte("a"), 999), '\r', '\n'),
	}
	tooLongConn := &auditCaptureConn{replies: replies, out: make([]byte, 1024)}
	tooLongClient := NewClient(tooLongConn)
	if err := tooLongClient.SendMessage(tooLong); !errors.Is(err, ErrLimitExceeded) {
		t.Fatalf("SendMessage 999-byte line = %v, want ErrLimitExceeded", err)
	}

	if tooLongConn.outLen != 0 {
		t.Fatalf("wire written for rejected 999-byte line: %d bytes", tooLongConn.outLen)
	}
}

func TestAuditClient(t *testing.T) {
	replies := []byte("250 ok\r\n250 ok\r\n354 go\r\n250 ok\r\n")

	for _, tc := range []struct {
		name  string
		reuse bool
	}{
		{"reuse=false", false},
		{"reuse=true", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn := &bufferTestConn{repeat: replies}
			client := NewClient(conn)
			msg := &Message{
				From:       "a@example.com",
				Recipients: []string{"r@example.com"},
				Body:       []byte("hello\r\n"),
			}

			var sendErr error
			var initialIn []byte
			if tc.reuse {
				initialIn = client.in
			}

			allocs := testing.AllocsPerRun(1, func() {
				for range allocSeriesCalls {
					if tc.reuse {
						client.in = initialIn
						client.inStart = 0
						client.inEnd = 0
					}

					if sendErr = client.SendMessage(msg); sendErr != nil {
						return
					}
				}
			})

			if sendErr != nil {
				t.Fatalf("SendMessage: %v", sendErr)
			}

			if allocs != 0 {
				t.Fatalf("client SendMessage series allocs = %v, want 0", allocs)
			}
		})
	}
}
