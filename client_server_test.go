package smtp_test

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/wirecats/smtp"
)

type capturedMessage struct {
	From       string
	Recipients []string
	Data       []byte
}

type captureHandler struct {
	mu       sync.Mutex
	messages []capturedMessage
}

func (h *captureHandler) HandleMessage(_ context.Context, env smtp.Envelope, data io.Reader) error {
	var buf bytes.Buffer
	if _, err := io.Copy(&buf, data); err != nil {
		return err
	}

	msg := capturedMessage{
		From:       string(env.From),
		Recipients: make([]string, len(env.Recipients)),
		Data:       append([]byte(nil), buf.Bytes()...),
	}
	for i, recipient := range env.Recipients {
		msg.Recipients[i] = string(recipient)
	}

	h.mu.Lock()
	h.messages = append(h.messages, msg)
	h.mu.Unlock()
	return nil
}

func (h *captureHandler) snapshot() []capturedMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedMessage, len(h.messages))
	copy(out, h.messages)
	return out
}

var errHandlerFailure = errors.New("handler failure")

type policyHandler struct {
	rejectFrom string
	failFrom   string
	badReplyTo string
	early      bool

	mu       sync.Mutex
	messages []capturedMessage
}

func (h *policyHandler) HandleMessage(_ context.Context, env smtp.Envelope, data io.Reader) error {
	from := string(env.From)
	if from == h.rejectFrom {
		return &smtp.ReplyError{Code: 550, Text: "5.7.1 rejected"}
	}

	if from == h.failFrom {
		return errHandlerFailure
	}

	if from == h.badReplyTo {
		return &smtp.ReplyError{Code: 250, Text: "invalid rejection code"}
	}

	if h.early {
		return nil
	}

	var buf bytes.Buffer
	if _, err := io.Copy(&buf, data); err != nil {
		return err
	}

	msg := capturedMessage{
		From:       from,
		Recipients: make([]string, len(env.Recipients)),
		Data:       append([]byte(nil), buf.Bytes()...),
	}
	for i, recipient := range env.Recipients {
		msg.Recipients[i] = string(recipient)
	}

	h.mu.Lock()
	h.messages = append(h.messages, msg)
	h.mu.Unlock()
	return nil
}

func (h *policyHandler) snapshot() []capturedMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]capturedMessage, len(h.messages))
	copy(out, h.messages)
	return out
}

type serveRunner struct {
	srv  *smtp.Server
	ln   net.Listener
	done chan error
}

func (r *serveRunner) run(ctx context.Context) {
	r.done <- r.srv.Serve(ctx, r.ln)
}

type serveConnRunner struct {
	srv  *smtp.Server
	conn net.Conn
	done chan error
}

func (r *serveConnRunner) run(ctx context.Context) {
	r.done <- r.srv.ServeConn(ctx, r.conn)
}

func waitRunnerDone(t *testing.T, done <-chan error) error {
	t.Helper()
	select {
	case err := <-done:
		return err
	case <-time.After(3 * time.Second):
		t.Fatal("runner did not finish")
		return nil
	}
}

func closeTestConn(t *testing.T, conn net.Conn) {
	t.Helper()
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Logf("close connection: %v", err)
	}
}

func closeTestListener(t *testing.T, ln net.Listener) {
	t.Helper()
	if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Logf("close listener: %v", err)
	}
}

func requireReplyCode(t *testing.T, err error, want int) {
	t.Helper()
	replyErr, ok := errors.AsType[*smtp.ReplyError](err)
	if !ok {
		t.Fatalf("err = %v, want *ReplyError with code %d", err, want)
	}

	if replyErr.Code != want {
		t.Fatalf("reply code = %d, want %d", replyErr.Code, want)
	}
}

func TestLibraryClientServerFlow(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	handler := &captureHandler{}
	srv := smtp.NewServer(smtp.ServerConfig{
		Hostname: "mx.test",
		Timeout:  2 * time.Second,
		Handler:  handler,
	})
	runner := &serveConnRunner{
		srv:  srv,
		conn: serverConn,
		done: make(chan error, 1),
	}
	go runner.run(context.Background())

	c := smtp.NewClient(clientConn, smtp.ClientConfig{
		LocalName: "client.test",
		Timeout:   2 * time.Second,
	})

	if err := c.ReadGreeting(); err != nil {
		t.Fatalf("ReadGreeting: %v", err)
	}

	if c.LastReply().Code != 220 {
		t.Fatalf("greeting code = %d", c.LastReply().Code)
	}

	if err := c.Ehlo(""); err != nil {
		t.Fatalf("Ehlo: %v", err)
	}

	if c.LastReply().Code != 250 || len(c.LastReply().Lines) < 3 {
		t.Fatalf("EHLO reply = %d with %d lines", c.LastReply().Code, len(c.LastReply().Lines))
	}

	params := []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("32"), HasValue: true}}
	if err := c.MailFrom("sender@example.com", params); err != nil {
		t.Fatalf("MailFrom: %v", err)
	}

	if err := c.RcptTo("one@example.com", nil); err != nil {
		t.Fatalf("RcptTo 1: %v", err)
	}

	if err := c.RcptTo("two@example.com", nil); err != nil {
		t.Fatalf("RcptTo 2: %v", err)
	}

	msg := []byte("Subject: test\r\n\r\n.first\r\n..two\r\n")
	if err := c.Data(bytes.NewReader(msg)); err != nil {
		t.Fatalf("Data: %v", err)
	}

	messages := handler.snapshot()
	if len(messages) != 1 {
		t.Fatalf("captured messages = %d, want 1", len(messages))
	}

	if messages[0].From != "sender@example.com" {
		t.Fatalf("From = %q", messages[0].From)
	}

	if len(messages[0].Recipients) != 2 || messages[0].Recipients[0] != "one@example.com" || messages[0].Recipients[1] != "two@example.com" {
		t.Fatalf("Recipients = %q", messages[0].Recipients)
	}

	if !bytes.Equal(messages[0].Data, msg) {
		t.Fatalf("Data = %q, want %q", messages[0].Data, msg)
	}

	if err := c.Send("", []string{"null@example.com"}, bytes.NewReader(nil)); err != nil {
		t.Fatalf("Send empty/null: %v", err)
	}

	messages = handler.snapshot()
	if len(messages) != 2 || messages[1].From != "" || len(messages[1].Data) != 0 {
		t.Fatalf("second message = %+v", messages)
	}

	if err := c.Noop(); err != nil {
		t.Fatalf("Noop: %v", err)
	}

	if err := c.Rset(); err != nil {
		t.Fatalf("Rset: %v", err)
	}

	if err := c.Helo("client.test"); err != nil {
		t.Fatalf("Helo: %v", err)
	}

	vrfy := smtp.Command{Command: []byte("VRFY"), Argument: []byte("user@example.com")}
	if err := c.Exec(&vrfy); err != nil {
		t.Fatalf("VRFY: %v", err)
	}

	if c.LastReply().Code != 252 {
		t.Fatalf("VRFY code = %d", c.LastReply().Code)
	}

	unknown := smtp.Command{Command: []byte("XFOO")}
	if err := c.Exec(&unknown); err != nil {
		t.Fatalf("unknown: %v", err)
	}

	if c.LastReply().Code != 502 {
		t.Fatalf("unknown code = %d", c.LastReply().Code)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn returned %v", err)
	}
}

func TestLibraryServerRejectionsAndLimits(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	handler := &policyHandler{
		rejectFrom: "reject@example.com",
		failFrom:   "fail@example.com",
		badReplyTo: "badreply@example.com",
	}
	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout:        2 * time.Second,
		MaxMessageSize: 16,
		MaxRecipients:  2,
		Handler:        handler,
	})
	runner := &serveConnRunner{
		srv:  srv,
		conn: serverConn,
		done: make(chan error, 1),
	}
	go runner.run(context.Background())

	c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
	if err := c.ReadGreeting(); err != nil {
		t.Fatalf("ReadGreeting: %v", err)
	}

	if err := c.Ehlo("client"); err != nil {
		t.Fatalf("Ehlo: %v", err)
	}

	requireReplyCode(t, c.RcptTo("r@example.com", nil), 503)

	requireReplyCode(t, c.MailFrom("a@example.com", []smtp.Parameter{
		{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true},
	}), 555)

	if err := c.MailFrom("reject@example.com", nil); err != nil {
		t.Fatalf("MailFrom reject: %v", err)
	}

	if err := c.RcptTo("r1@example.com", nil); err != nil {
		t.Fatalf("RcptTo 1: %v", err)
	}

	requireReplyCode(t, c.RcptTo("r2@example.com", []smtp.Parameter{
		{Key: []byte("NOTIFY"), Value: []byte("FAILURE"), HasValue: true},
	}), 555)

	if err := c.RcptTo("r2@example.com", nil); err != nil {
		t.Fatalf("RcptTo 2: %v", err)
	}

	requireReplyCode(t, c.RcptTo("r3@example.com", nil), 452)
	requireReplyCode(t, c.Data(bytes.NewReader([]byte("hello\r\n"))), 550)

	if err := c.MailFrom("fail@example.com", nil); err != nil {
		t.Fatalf("MailFrom fail: %v", err)
	}

	if err := c.RcptTo("r@example.com", nil); err != nil {
		t.Fatalf("RcptTo after fail: %v", err)
	}

	requireReplyCode(t, c.Data(bytes.NewReader([]byte("hello\r\n"))), 451)

	if err := c.MailFrom("badreply@example.com", nil); err != nil {
		t.Fatalf("MailFrom badreply: %v", err)
	}

	if err := c.RcptTo("r@example.com", nil); err != nil {
		t.Fatalf("RcptTo badreply: %v", err)
	}

	requireReplyCode(t, c.Data(bytes.NewReader([]byte("hello\r\n"))), 451)

	if err := c.MailFrom("a@example.com", nil); err != nil {
		t.Fatalf("MailFrom too-big: %v", err)
	}

	if err := c.RcptTo("r@example.com", nil); err != nil {
		t.Fatalf("RcptTo too-big: %v", err)
	}

	big := append(bytes.Repeat([]byte("a"), 15), '\r', '\n')
	requireReplyCode(t, c.Data(bytes.NewReader(big)), 552)
	requireReplyCode(t, c.Data(bytes.NewReader([]byte("hello\r\n"))), 503)

	if err := c.Noop(); err != nil {
		t.Fatalf("Noop after 552: %v", err)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn returned %v", err)
	}

	if len(handler.snapshot()) != 0 {
		t.Fatalf("policy handler captured rejected messages: %+v", handler.snapshot())
	}
}

func TestLibraryServerEarlyHandlerAndTrailingData(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout: 2 * time.Second,
		Handler: &policyHandler{early: true},
	})
	runner := &serveConnRunner{
		srv:  srv,
		conn: serverConn,
		done: make(chan error, 1),
	}
	go runner.run(context.Background())

	c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
	if err := c.ReadGreeting(); err != nil {
		t.Fatalf("ReadGreeting: %v", err)
	}

	if err := c.Ehlo("client"); err != nil {
		t.Fatalf("Ehlo: %v", err)
	}

	if err := c.MailFrom("a@example.com", nil); err != nil {
		t.Fatalf("MailFrom: %v", err)
	}

	if err := c.RcptTo("r@example.com", nil); err != nil {
		t.Fatalf("RcptTo: %v", err)
	}

	if err := c.Data(bytes.NewReader([]byte("hello\r\nworld\r\n"))); err != nil {
		t.Fatalf("Data with early handler: %v", err)
	}

	if err := c.Noop(); err != nil {
		t.Fatalf("Noop after drained data: %v", err)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn returned %v", err)
	}

	// Pipelined DATA followed immediately by NOOP and QUIT in one stream.
	pipelineServerConn, pipelineClientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, pipelineServerConn)
		closeTestConn(t, pipelineClientConn)
	})

	pipelineSrv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})
	pipelineRunner := &serveConnRunner{
		srv:  pipelineSrv,
		conn: pipelineServerConn,
		done: make(chan error, 1),
	}
	go pipelineRunner.run(context.Background())

	raw := newTestClient(pipelineClientConn)
	if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
		t.Fatalf("pipeline greeting: (%v, %d)", err, raw.reply.Code)
	}

	wire := []byte("EHLO x\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\nhello\r\n.\r\nNOOP\r\nQUIT\r\n")
	writeDone := make(chan error, 1)
	go raw.writeFragmented(wire, 3, writeDone)

	wantCodes := []int{250, 250, 250, 354, 250, 250, 221}
	for i, want := range wantCodes {
		if err := raw.readReply(); err != nil {
			t.Fatalf("pipeline reply %d: %v", i, err)
		}

		if raw.reply.Code != want {
			t.Fatalf("pipeline reply %d = %d, want %d", i, raw.reply.Code, want)
		}
	}

	if err := <-writeDone; err != nil {
		t.Fatalf("pipeline write: %v", err)
	}

	if err := waitRunnerDone(t, pipelineRunner.done); err != nil {
		t.Fatalf("pipeline ServeConn returned %v", err)
	}
}

func TestLibraryServerHostnameValidation(t *testing.T) {
	maxHostname := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." +
		strings.Repeat("c", 63) + "." + strings.Repeat("d", 63)

	cases := []struct {
		name     string
		hostname string
		want     string
	}{
		{"empty", "", "localhost"},
		{"too long", strings.Repeat("a", 600), "localhost"},
		{"header injection", "bad\r\n250 injected", "localhost"},
		{"space", "bad host", "localhost"},
		{"non ascii", "почта.рф", "localhost"},
		{"empty label", "bad..host", "localhost"},
		{"long label", strings.Repeat("a", 64) + ".test", "localhost"},
		{"max valid length", maxHostname, maxHostname},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			t.Cleanup(func() {
				closeTestConn(t, serverConn)
				closeTestConn(t, clientConn)
			})

			srv := smtp.NewServer(smtp.ServerConfig{
				Hostname:       tc.hostname,
				Timeout:        2 * time.Second,
				MaxMessageSize: 1<<62 - 1,
			})
			runner := &serveConnRunner{
				srv:  srv,
				conn: serverConn,
				done: make(chan error, 1),
			}
			go runner.run(context.Background())

			c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
			if err := c.ReadGreeting(); err != nil {
				t.Fatalf("ReadGreeting: %v", err)
			}

			reply := c.LastReply()
			if reply.Code != 220 || len(reply.Lines) != 1 || string(reply.Lines[0].Text) != tc.want+" ESMTP ready" {
				t.Fatalf("greeting = %d lines=%d", reply.Code, len(reply.Lines))
			}

			if err := c.Ehlo("client.test"); err != nil {
				t.Fatalf("Ehlo: %v", err)
			}

			reply = c.LastReply()
			if reply.Code != 250 || len(reply.Lines) < 3 || string(reply.Lines[0].Text) != tc.want {
				t.Fatalf("EHLO reply = %d lines=%d", reply.Code, len(reply.Lines))
			}

			if err := c.Helo("client.test"); err != nil {
				t.Fatalf("Helo: %v", err)
			}

			reply = c.LastReply()
			if reply.Code != 250 || len(reply.Lines) != 1 || string(reply.Lines[0].Text) != tc.want {
				t.Fatalf("HELO reply = %d lines=%d", reply.Code, len(reply.Lines))
			}

			if err := c.Quit(); err != nil {
				t.Fatalf("Quit: %v", err)
			}

			if err := waitRunnerDone(t, runner.done); err != nil {
				t.Fatalf("ServeConn: %v", err)
			}
		})
	}
}

func TestLibraryServerServeContextAndArgs(t *testing.T) {
	if err := smtp.NewServer().Serve(context.Background(), nil); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("Serve nil listener err = %v", err)
	}

	if err := smtp.NewServer().ServeConn(context.Background(), nil); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("ServeConn nil conn err = %v", err)
	}

	if err := smtp.NewServer().ListenAndServe(context.Background(), "127.0.0.1:-1"); err == nil {
		t.Fatal("ListenAndServe invalid address returned nil")
	}

	var lc net.ListenConfig
	ln, listenErr := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if listenErr != nil {
		t.Fatalf("Listen: %v", listenErr)
	}

	srv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})
	ctx, cancel := context.WithCancel(context.Background())
	runner := &serveRunner{
		srv:  srv,
		ln:   ln,
		done: make(chan error, 1),
	}
	go runner.run(ctx)

	dialer := net.Dialer{Timeout: time.Second}
	conn, dialErr := dialer.DialContext(ctx, "tcp", ln.Addr().String())
	if dialErr != nil {
		cancel()
		t.Fatalf("Dial: %v", dialErr)
	}

	t.Cleanup(func() {
		closeTestConn(t, conn)
	})

	c := smtp.NewClient(conn, smtp.ClientConfig{Timeout: time.Second})
	if err := c.ReadGreeting(); err != nil {
		cancel()
		t.Fatalf("ReadGreeting: %v", err)
	}

	ln2, listenErr2 := lc.Listen(ctx, "tcp", "127.0.0.1:0")
	if listenErr2 != nil {
		cancel()
		t.Fatalf("Listen second: %v", listenErr2)
	}

	if err := srv.Serve(context.Background(), ln2); err == nil {
		t.Fatal("concurrent Serve returned nil")
	}

	closeTestListener(t, ln2)
	cancel()
	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("Serve after cancel returned %v", err)
	}

	if err := c.Noop(); err == nil {
		t.Fatal("Noop after server shutdown returned nil")
	}

	if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		t.Fatalf("Close: %v", err)
	}
}

func TestLibraryClientArgumentAndErrorPaths(t *testing.T) {
	c := smtp.NewClient(nil)
	if err := c.ReadGreeting(); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("nil conn ReadGreeting err = %v", err)
	}

	if err := c.ReadReply(); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("nil conn ReadReply err = %v", err)
	}

	if err := c.Exec(nil); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("Exec nil err = %v", err)
	}

	if err := c.Send("a@b", nil, nil); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("Send no recipients err = %v", err)
	}

	if err := c.Close(); err != nil {
		t.Fatalf("Close nil conn err = %v", err)
	}

	replyErr := &smtp.ReplyError{Code: 550, Text: "5.7.1 denied"}
	if !strings.Contains(replyErr.Error(), "550") || !strings.Contains(replyErr.Error(), "denied") {
		t.Fatalf("ReplyError.Error = %q", replyErr.Error())
	}

	emptyReplyErr := &smtp.ReplyError{Code: 451}
	if !strings.Contains(emptyReplyErr.Error(), "451") {
		t.Fatalf("ReplyError empty text = %q", emptyReplyErr.Error())
	}

	var nilReplyErr *smtp.ReplyError
	if nilReplyErr.Error() == "" {
		t.Fatal("nil ReplyError.Error returned empty string")
	}

	var nilHandler smtp.HandlerFunc
	if err := nilHandler.HandleMessage(context.Background(), smtp.Envelope{}, nil); err != nil {
		t.Fatalf("nil HandlerFunc err = %v", err)
	}

	called := false
	handler := smtp.HandlerFunc(func(_ context.Context, _ smtp.Envelope, _ io.Reader) error {
		called = true
		return nil
	})
	if err := handler.HandleMessage(context.Background(), smtp.Envelope{}, nil); err != nil || !called {
		t.Fatalf("HandlerFunc call: (%v, %v)", err, called)
	}
}
