package smtp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"strings"
	"testing"
	"time"
)

type bufferTestConn struct {
	readData    []byte
	readMax     int
	eofWithData bool
	repeat      []byte
	repeatPos   int
	writes      int
	record      bool
	written     bytes.Buffer
}

func (c *bufferTestConn) Read(p []byte) (int, error) {
	if len(c.repeat) > 0 {
		if c.repeatPos >= len(c.repeat) {
			c.repeatPos = 0
		}

		n := copy(p, c.repeat[c.repeatPos:])
		c.repeatPos += n
		return n, nil
	}

	if len(c.readData) == 0 {
		return 0, io.EOF
	}

	n := min(len(p), len(c.readData))
	if c.readMax > 0 {
		n = min(n, c.readMax)
	}

	copy(p, c.readData[:n])
	c.readData = c.readData[n:]
	if c.eofWithData && len(c.readData) == 0 {
		return n, io.EOF
	}

	return n, nil
}

func (c *bufferTestConn) Write(p []byte) (int, error) {
	c.writes++
	if c.record {
		_, _ = c.written.Write(p)
	}

	return len(p), nil
}
func (*bufferTestConn) Close() error                { return nil }
func (*bufferTestConn) LocalAddr() net.Addr         { return bufferTestAddr{} }
func (*bufferTestConn) RemoteAddr() net.Addr        { return bufferTestAddr{} }
func (*bufferTestConn) SetDeadline(time.Time) error { return nil }
func (*bufferTestConn) SetReadDeadline(time.Time) error {
	return nil
}

func (*bufferTestConn) SetWriteDeadline(time.Time) error {
	return nil
}

type bufferTestAddr struct{}

func (bufferTestAddr) Network() string { return "buffer-test" }
func (bufferTestAddr) String() string  { return "buffer-test" }

func TestClientLongSessionInputBufferReuse(t *testing.T) {
	conn := &bufferTestConn{repeat: []byte("250 ok\r\n250 ok\r\n354 go\r\n250 ok\r\n")}
	client := NewClient(conn)
	msg := &Message{
		From:       "a@example.com",
		Recipients: []string{"r@example.com"},
		Body:       []byte("hello\r\n"),
	}

	var sendErr error
	allocs := testing.AllocsPerRun(1, func() {
		for range 512 {
			if sendErr = client.SendMessage(msg); sendErr != nil {
				return
			}
		}
	})

	if sendErr != nil {
		t.Fatalf("SendMessage: %v", sendErr)
	}

	if allocs != 0 {
		t.Fatalf("allocations over 512 SendMessage calls = %.0f, want 0", allocs)
	}

	if len(client.in) != 4096 {
		t.Fatalf("client input buffer grew to %d, want 4096", len(client.in))
	}

	if client.inStart != 0 || client.inEnd != 0 {
		t.Fatalf("client input indices = (%d, %d), want (0, 0)", client.inStart, client.inEnd)
	}
}

func TestServerInputBufferReuse(t *testing.T) {
	var wire bytes.Buffer
	wire.WriteString("EHLO client\r\n")
	for range 1000 {
		wire.WriteString("NOOP\r\n")
	}

	wire.WriteString("MAIL FROM:<a@example.com>\r\n")
	wire.WriteString("RCPT TO:<r@example.com>\r\n")
	wire.WriteString("DATA\r\n")
	for range 1000 {
		wire.Write(bytes.Repeat([]byte("a"), 40))
		wire.WriteString("\r\n")
	}

	wire.WriteString(".\r\nQUIT\r\n")

	conn := &bufferTestConn{readData: wire.Bytes(), readMax: 4096}
	srv := NewServer(ServerConfig{Timeout: time.Second})
	sess := &serverSession{srv: srv, conn: conn}
	if err := sess.serve(context.Background()); err != nil {
		t.Fatalf("serve: %v", err)
	}

	if len(sess.in) != 4096 {
		t.Fatalf("server input buffer grew to %d, want 4096", len(sess.in))
	}
}

type multilineReplyServer struct {
	conn  net.Conn
	reply string
	done  chan error
}

func (s *multilineReplyServer) run() {
	buf := make([]byte, 1024)
	if _, err := io.WriteString(s.conn, "220 test\r\n"); err != nil {
		s.done <- err
		return
	}

	if _, err := s.conn.Read(buf); err != nil {
		s.done <- err
		return
	}

	if _, err := io.WriteString(s.conn, s.reply); err != nil {
		s.done <- err
		return
	}

	if _, err := s.conn.Read(buf); err != nil {
		s.done <- err
		return
	}

	_, err := io.WriteString(s.conn, "221 bye\r\n")
	s.done <- err
}

func TestClientLargeMultilineReply(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		if err := serverConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Logf("close server conn: %v", err)
		}
		if err := clientConn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Logf("close client conn: %v", err)
		}
	})

	payload := strings.Repeat("a", 500)
	var reply strings.Builder
	reply.WriteString("250-test\r\n")
	for range 30 {
		reply.WriteString("250-")
		reply.WriteString(payload)
		reply.WriteString("\r\n")
	}

	reply.WriteString("250 ")
	reply.WriteString(payload)
	reply.WriteString("\r\n")

	server := &multilineReplyServer{
		conn:  serverConn,
		reply: reply.String(),
		done:  make(chan error, 1),
	}
	go server.run()

	client := NewClient(clientConn, ClientConfig{Timeout: time.Second})
	if err := client.ReadGreeting(); err != nil {
		t.Fatalf("ReadGreeting: %v", err)
	}

	if err := client.Ehlo("client"); err != nil {
		t.Fatalf("Ehlo large reply: %v", err)
	}

	if len(client.LastReply().Lines) != 32 {
		t.Fatalf("EHLO reply lines = %d, want 32", len(client.LastReply().Lines))
	}

	if err := client.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	select {
	case err := <-server.done:
		if err != nil {
			t.Fatalf("multiline server: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("multiline server did not finish")
	}
}

func TestServerPipelinedReplyBatching(t *testing.T) {
	conn := &bufferTestConn{readData: []byte("NOOP\r\nNOOP\r\nNOOP\r\nQUIT\r\n"), record: true}
	srv := NewServer(ServerConfig{Timeout: time.Second})
	sess := &serverSession{srv: srv, conn: conn}
	if err := sess.serve(context.Background()); err != nil {
		t.Fatalf("serve: %v", err)
	}

	if conn.writes != 2 {
		t.Fatalf("writes = %d, want 2 (greeting + batched pipelined replies)", conn.writes)
	}

	if got := strings.Count(conn.written.String(), "250 2.0.0 OK\r\n"); got != 3 {
		t.Fatalf("NOOP replies = %d, want 3; output=%q", got, conn.written.String())
	}

	if !strings.HasSuffix(conn.written.String(), "221 2.0.0 Bye\r\n") {
		t.Fatalf("output missing QUIT reply: %q", conn.written.String())
	}
}

func TestDataReaderTransportEOF(t *testing.T) {
	t.Run("truncated data returns unexpected EOF and is sticky", func(t *testing.T) {
		conn := &bufferTestConn{readData: []byte("hello\r\n"), eofWithData: true}
		sess := &serverSession{srv: NewServer(ServerConfig{Timeout: time.Second}), conn: conn}
		reader := dataReader{session: sess}
		buf := make([]byte, 32)

		n, err := reader.Read(buf)
		if err != nil || n != len("hello\r\n") || string(buf[:n]) != "hello\r\n" {
			t.Fatalf("first Read = (%d, %q, %v)", n, buf[:n], err)
		}

		for range 2 {
			n, err = reader.Read(buf)
			if n != 0 || !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("truncated Read = (%d, %v), want ErrUnexpectedEOF", n, err)
			}
		}

		if !errors.Is(sess.dataErr, io.ErrUnexpectedEOF) {
			t.Fatalf("session dataErr = %v, want ErrUnexpectedEOF", sess.dataErr)
		}

		if sess.dataDone {
			t.Fatal("dataDone set on truncated DATA")
		}
	})

	t.Run("complete terminator with EOF in same read", func(t *testing.T) {
		conn := &bufferTestConn{readData: []byte("hello\r\n.\r\n"), eofWithData: true}
		sess := &serverSession{srv: NewServer(ServerConfig{Timeout: time.Second}), conn: conn}
		reader := dataReader{session: sess}
		buf := make([]byte, 32)

		n, err := reader.Read(buf)
		if err != nil || n != len("hello\r\n") || string(buf[:n]) != "hello\r\n" {
			t.Fatalf("first Read = (%d, %q, %v)", n, buf[:n], err)
		}

		n, err = reader.Read(buf)
		if n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("final Read = (%d, %v), want io.EOF", n, err)
		}

		if !sess.dataDone || sess.dataErr != nil {
			t.Fatalf("session state = (dataDone=%v, dataErr=%v)", sess.dataDone, sess.dataErr)
		}
	})
}

func TestServerSessionMemoryPerConnection(t *testing.T) {
	const sessions = 64

	conns := make([]*bufferTestConn, sessions)
	for i := range conns {
		conns[i] = &bufferTestConn{readData: []byte("QUIT\r\n")}
	}

	srv := NewServer(ServerConfig{Timeout: time.Second})
	runtime.GC()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for i := range conns {
		if err := srv.ServeConn(context.Background(), conns[i]); err != nil {
			t.Fatalf("ServeConn %d: %v", i, err)
		}
	}

	runtime.ReadMemStats(&after)

	perConn := (after.TotalAlloc - before.TotalAlloc) / sessions
	t.Logf("server allocations per connection: %d bytes", perConn)
	if perConn > 64<<10 {
		t.Fatalf("server allocations per connection = %d bytes, want <= 65536", perConn)
	}

	for i, conn := range conns {
		if conn.writes < 2 {
			t.Fatalf("connection %d writes = %d, want greeting+QUIT replies", i, conn.writes)
		}
	}
}
