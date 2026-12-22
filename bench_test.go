package smtp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

var (
	benchInt     int
	benchBool    bool
	errBenchSink error
)

func dataBenchMessage(size int) []byte {
	var buf bytes.Buffer
	for buf.Len() < size {
		buf.WriteString("Line with some typical message content . inside.\r\n")
		if buf.Len()%100 < 20 {
			buf.WriteString(".leading dot line\r\n")
		}
	}

	return buf.Bytes()
}

func BenchmarkEncodeCommandLineMail(b *testing.B) {
	cmd := CommandLine{
		Verb: []byte("MAIL"),
		Path: []byte("\"user name\"@example.com"),
		Params: []Parameter{
			{Key: []byte("SIZE"), Value: []byte("123456"), HasValue: true},
			{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true},
			{Key: []byte("SMTPUTF8")},
		},
	}
	dst := make([]byte, MaxCommandLine)
	var n int
	var err error
	length, err := testEncoder.CommandLineLength(&cmd)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(length))
	for b.Loop() {
		n, err = testEncoder.EncodeCommandLine(dst, &cmd)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkEncodeCommandLineNearLimit(b *testing.B) {
	cmd := CommandLine{Verb: []byte("NOOP"), Argument: bytes.Repeat([]byte("a"), 505)}
	dst := make([]byte, MaxCommandLine)
	var n int
	var err error
	length, err := testEncoder.CommandLineLength(&cmd)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(length))
	for b.Loop() {
		n, err = testEncoder.EncodeCommandLine(dst, &cmd)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeCommandLineMail(b *testing.B) {
	src := []byte("MAIL FROM:<\"user name\"@example.com> SIZE=123456 BODY=8BITMIME SMTPUTF8\r\n")
	params := make([]Parameter, 4)
	var cmd CommandLine
	cmdPtr := &cmd
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeCommandLine(src, cmdPtr, params)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeCommandLineNearLimit(b *testing.B) {
	src := []byte("NOOP " + string(bytes.Repeat([]byte("a"), 505)) + "\r\n")
	var cmd CommandLine
	cmdPtr := &cmd
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeCommandLine(src, cmdPtr, nil)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeCommandLineMalformed(b *testing.B) {
	src := []byte("MAIL FROM:<bad> BAD=\r\n")
	var cmd CommandLine
	cmdPtr := &cmd
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeCommandLine(src, cmdPtr, nil)
	}
	errBenchSink = err
}

func BenchmarkDecodeCommandLineInsufficientDescriptors(b *testing.B) {
	src := []byte("MAIL FROM:<a@b> A=1 B=2 C=3\r\n")
	params := make([]Parameter, 2)
	var cmd CommandLine
	cmdPtr := &cmd
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeCommandLine(src, cmdPtr, params)
	}
	errBenchSink = err
}

func BenchmarkEncodeReplySingle(b *testing.B) {
	reply := Reply{Code: 250, Text: []byte("2.1.0 OK")}
	dst := make([]byte, MaxReplyLine)
	var n int
	var err error
	length, err := testEncoder.ReplyLength(&reply)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(length))
	for b.Loop() {
		n, err = testEncoder.EncodeReply(dst, &reply)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeReplySingle(b *testing.B) {
	src := []byte("250 2.1.0 OK\r\n")
	lines := make([]ReplyLine, 4)
	var reply Reply
	replyPtr := &reply
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkEncodeReplyMultiline(b *testing.B) {
	reply := Reply{Code: 250, Lines: []ReplyLine{
		{Text: []byte("mail.example")},
		{Text: []byte("SIZE 1048576")},
		{Text: []byte("PIPELINING")},
		{Text: []byte("HELP")},
	}}
	dst := make([]byte, 4*MaxReplyLine)
	var n int
	var err error
	length, err := testEncoder.ReplyLength(&reply)
	if err != nil {
		b.Fatal(err)
	}

	b.ReportAllocs()
	b.SetBytes(int64(length))
	for b.Loop() {
		n, err = testEncoder.EncodeReply(dst, &reply)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeReplyMultiline(b *testing.B) {
	src := []byte("250-mail.example\r\n250-SIZE 1048576\r\n250-PIPELINING\r\n250 HELP\r\n")
	lines := make([]ReplyLine, 8)
	var reply Reply
	replyPtr := &reply
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeReplyMalformed(b *testing.B) {
	src := []byte("250-first\r\n550 inconsistent\r\n")
	lines := make([]ReplyLine, 4)
	var reply Reply
	replyPtr := &reply
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	errBenchSink = err
}

func BenchmarkDecodeReplyInsufficientDescriptors(b *testing.B) {
	src := []byte("250-a\r\n250-b\r\n250-c\r\n")
	lines := make([]ReplyLine, 2)
	var reply Reply
	replyPtr := &reply
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	errBenchSink = err
}

func BenchmarkEncodeData(b *testing.B) {
	msg := dataBenchMessage(4096)
	var enc Encoder
	dst := make([]byte, len(msg)+len(msg)/10+16)
	var written int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(msg)))
	for b.Loop() {
		enc.Reset()
		_, written, done, err = enc.EncodeData(dst, msg, true)
	}
	benchInt = written
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeData(b *testing.B) {
	msg := dataBenchMessage(4096)
	var enc Encoder
	wire := make([]byte, len(msg)+len(msg)/10+16)
	_, written, _, err := enc.EncodeData(wire, msg, true)
	if err != nil {
		b.Fatal(err)
	}

	wire = wire[:written]
	var dec Decoder
	dst := make([]byte, len(msg)+16)
	var consumed, out int
	var done bool
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		dec.Reset()
		consumed, out, done, err = dec.DecodeData(dst, wire)
	}
	benchInt = consumed + out
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeDataFragmented(b *testing.B) {
	msg := []byte("hello\r\n.world\r\n\r\n")
	var enc Encoder
	wire := make([]byte, 64)
	_, n, _, err := enc.EncodeData(wire, msg, true)
	if err != nil {
		b.Fatal(err)
	}

	wire = wire[:n]
	var dec Decoder
	dst := make([]byte, len(msg)+4)
	var consumed, written, offset int
	var done bool
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		dec.Reset()
		offset = 0
		for j := 0; j < len(wire); j++ {
			consumed, written, done, err = dec.DecodeData(dst[offset:], wire[j:j+1])
			if err != nil {
				b.Fatal(err)
			}

			offset += written
		}
	}
	benchInt = consumed + offset
	benchBool = done
	errBenchSink = err
}

func BenchmarkEncodeDataFragmented(b *testing.B) {
	msg := []byte("hello\r\n.world\r\n\r\n")
	dst := make([]byte, 64)
	var enc Encoder
	var consumed, written, offset int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(msg)))
	for b.Loop() {
		enc.Reset()
		offset = 0
		for j := 0; j < len(msg); j++ {
			consumed, written, done, err = enc.EncodeData(dst[offset:], msg[j:j+1], j == len(msg)-1)
			if err != nil {
				b.Fatal(err)
			}

			offset += written
		}
	}
	benchInt = consumed + offset
	benchBool = done
	errBenchSink = err
}

func BenchmarkEncodeDataInsufficientCapacity(b *testing.B) {
	msg := []byte("hello\r\n")
	var enc Encoder
	var err error
	var consumed, written int
	var done bool
	b.ReportAllocs()
	for b.Loop() {
		enc.Reset()
		consumed, written, done, err = enc.EncodeData(nil, msg, false)
	}
	benchInt = consumed + written
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeDataMalformed(b *testing.B) {
	src := []byte("hello\rX\r\n")
	var dec Decoder
	dst := make([]byte, 64)
	var consumed, written int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		dec.Reset()
		consumed, written, done, err = dec.DecodeData(dst, src)
	}
	benchInt = consumed + written
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeDataInsufficientCapacity(b *testing.B) {
	src := []byte("hello\r\n.\r\n")
	var dec Decoder
	var consumed, written int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		dec.Reset()
		consumed, written, done, err = dec.DecodeData(nil, src)
	}
	benchInt = consumed + written
	benchBool = done
	errBenchSink = err
}

func BenchmarkReuseCommand(b *testing.B) {
	src := []byte("RCPT TO:<postmaster@example.com> NOTIFY=FAILURE\r\n")
	params := make([]Parameter, 2)
	dst := make([]byte, MaxCommandLine)
	var cmd CommandLine
	cmdPtr := &cmd
	var written int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		*cmdPtr = CommandLine{}
		_, err = testDecoder.DecodeCommandLine(src, cmdPtr, params)
		if err != nil {
			b.Fatal(err)
		}

		written, err = testEncoder.EncodeCommandLine(dst, cmdPtr)
		if err != nil {
			b.Fatal(err)
		}
	}
	benchInt = written
	errBenchSink = err
}

type benchConn struct {
	replies []byte
	pos     int
}

func (*benchConn) Write(p []byte) (int, error) {
	return len(p), nil
}

func (c *benchConn) Read(p []byte) (int, error) {
	if c.pos >= len(c.replies) {
		return 0, io.EOF
	}

	n := copy(p, c.replies[c.pos:])
	c.pos += n
	return n, nil
}

func (*benchConn) Close() error                     { return nil }
func (*benchConn) LocalAddr() net.Addr              { return benchAddr{} }
func (*benchConn) RemoteAddr() net.Addr             { return benchAddr{} }
func (*benchConn) SetDeadline(time.Time) error      { return nil }
func (*benchConn) SetReadDeadline(time.Time) error  { return nil }
func (*benchConn) SetWriteDeadline(time.Time) error { return nil }

type benchAddr struct{}

func (benchAddr) Network() string { return "bench" }
func (benchAddr) String() string  { return "bench" }

func BenchmarkClientSendMessageShortLines(b *testing.B) {
	line := "0123456789abcdef0123456789abcdef\r\n"
	body := []byte(strings.Repeat(line, (1<<20)/len(line)))
	benchmarkClientSendMessage(b, body)
}

func BenchmarkClientSendMessageLongLines(b *testing.B) {
	line := strings.Repeat("a", 990) + "\r\n"
	body := []byte(strings.Repeat(line, (1<<20)/len(line)))
	benchmarkClientSendMessage(b, body)
}

func benchmarkClientSendMessage(b *testing.B, body []byte) {
	b.Helper()

	conn := &benchConn{
		replies: []byte("250 ok\r\n250 ok\r\n354 go\r\n250 ok\r\n"),
	}
	client := NewClient(conn)
	msg := &Message{
		From:       "a@example.com",
		Recipients: []string{"r@example.com"},
		Subject:    "bench",
		Body:       body,
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		conn.pos = 0
		// Keep the reply buffer indices at their base so this benchmark isolates
		// message assembly; block 17/30 track reply-buffer reuse separately.
		client.inStart = 0
		client.inEnd = 0
		if err := client.SendMessage(msg); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkAuditSend(b *testing.B) {
	b.Run("ShortMessage", func(b *testing.B) {
		benchmarkClientSendMessage(b, []byte("hello world\r\n"))
	})
	b.Run("ManyLineBreaks", func(b *testing.B) {
		benchmarkClientSendMessage(b, bytes.Repeat([]byte("x\r\n"), 1<<15))
	})
	b.Run("LongLines", func(b *testing.B) {
		line := strings.Repeat("a", 990) + "\r\n"
		benchmarkClientSendMessage(b, []byte(strings.Repeat(line, (1<<20)/len(line))))
	})
}

type benchServeConn struct {
	srv  *Server
	conn net.Conn
	done chan error
}

func (r *benchServeConn) run() {
	r.done <- r.srv.ServeConn(context.Background(), r.conn)
}

func BenchmarkClientServerSendMessage(b *testing.B) {
	serverConn, clientConn := net.Pipe()
	b.Cleanup(func() {
		if err := serverConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			b.Logf("close server conn: %v", err)
		}
		if err := clientConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			b.Logf("close client conn: %v", err)
		}
	})

	srv := NewServer(ServerConfig{
		Timeout: 5 * time.Second,
		Handler: HandlerFunc(func(_ context.Context, _ Envelope, data io.Reader) error {
			_, err := io.Copy(io.Discard, data)
			return err
		}),
	})
	runner := &benchServeConn{srv: srv, conn: serverConn, done: make(chan error, 1)}
	go runner.run()

	client := NewClient(clientConn, ClientConfig{Timeout: 5 * time.Second})
	if err := client.ReadGreeting(); err != nil {
		b.Fatalf("ReadGreeting: %v", err)
	}

	if err := client.Ehlo("bench"); err != nil {
		b.Fatalf("Ehlo: %v", err)
	}

	msg := &Message{
		From:       "a@example.com",
		Recipients: []string{"r@example.com"},
		Subject:    "bench",
		Body:       []byte("hello world\r\n"),
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(msg.Body)))
	for b.Loop() {
		if err := client.SendMessage(msg); err != nil {
			b.Fatal(err)
		}
	}

	if err := client.Quit(); err != nil {
		b.Fatalf("Quit: %v", err)
	}

	if err := <-runner.done; err != nil {
		b.Fatalf("ServeConn: %v", err)
	}
}

func benchmarkClientServerSend(b *testing.B, body []byte, handler MessageHandler) {
	b.Helper()

	serverConn, clientConn := net.Pipe()
	defer func() {
		if err := serverConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			b.Logf("close server conn: %v", err)
		}
		if err := clientConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			b.Logf("close client conn: %v", err)
		}
	}()

	srv := NewServer(ServerConfig{
		Timeout:        5 * time.Second,
		MaxMessageSize: 2 << 20,
		Handler:        handler,
	})
	runner := &benchServeConn{srv: srv, conn: serverConn, done: make(chan error, 1)}
	go runner.run()

	client := NewClient(clientConn, ClientConfig{Timeout: 5 * time.Second})
	if err := client.ReadGreeting(); err != nil {
		b.Fatalf("ReadGreeting: %v", err)
	}

	if err := client.Ehlo("bench"); err != nil {
		b.Fatalf("Ehlo: %v", err)
	}

	msg := &Message{
		From:       "a@example.com",
		Recipients: []string{"r@example.com"},
		Subject:    "bench",
		Body:       body,
	}

	b.ReportAllocs()
	b.SetBytes(int64(len(body)))
	for b.Loop() {
		if err := client.SendMessage(msg); err != nil {
			b.Fatal(err)
		}
	}

	if err := client.Quit(); err != nil {
		b.Fatalf("Quit: %v", err)
	}

	if err := <-runner.done; err != nil {
		b.Fatalf("ServeConn: %v", err)
	}
}

func BenchmarkClientServerTransactions(b *testing.B) {
	ioHandler := HandlerFunc(func(_ context.Context, _ Envelope, data io.Reader) error {
		_, err := io.Copy(io.Discard, data)
		return err
	})

	small := []byte("hello world\r\n")
	line := strings.Repeat("a", 70) + "\r\n"
	large := []byte(strings.Repeat(line, (1<<20)/len(line)))

	b.Run("Small/nil-handler", func(b *testing.B) {
		benchmarkClientServerSend(b, small, nil)
	})
	b.Run("Small/io-copy", func(b *testing.B) {
		benchmarkClientServerSend(b, small, ioHandler)
	})
	b.Run("1MiB/nil-handler", func(b *testing.B) {
		benchmarkClientServerSend(b, large, nil)
	})
	b.Run("1MiB/io-copy", func(b *testing.B) {
		benchmarkClientServerSend(b, large, ioHandler)
	})
}
