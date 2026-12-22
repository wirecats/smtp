package smtp_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"slices"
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

func newTestTLSConfigs(t *testing.T) (serverCfg, clientCfg *tls.Config) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate TLS key: %v", err)
	}

	template := x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}

	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create TLS certificate: %v", err)
	}

	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse TLS certificate: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(leaf)

	serverCfg = &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}},
	}
	clientCfg = &tls.Config{
		MinVersion: tls.VersionTLS12,
		RootCAs:    pool,
		ServerName: "localhost",
	}

	return serverCfg, clientCfg
}

type readerThenError struct {
	data []byte
	err  error
}

func (r *readerThenError) Read(p []byte) (int, error) {
	if len(r.data) > 0 {
		n := copy(p, r.data)
		r.data = r.data[n:]
		return n, nil
	}

	return 0, r.err
}

type chunkReader struct {
	data []byte
	max  int
}

func (r *chunkReader) Read(p []byte) (int, error) {
	if len(r.data) == 0 {
		return 0, io.EOF
	}

	n := min(len(p), len(r.data), r.max)
	copy(p, r.data[:n])
	r.data = r.data[n:]
	return n, nil
}

type authCall struct {
	mechanism string
	username  string
	password  string
}

type authRecorder struct {
	mu           sync.Mutex
	calls        []authCall
	wantUsername string
	wantPassword string
}

func (a *authRecorder) Authenticate(_ context.Context, mechanism, username, password string) error {
	a.mu.Lock()
	a.calls = append(a.calls, authCall{mechanism: mechanism, username: username, password: password})
	a.mu.Unlock()

	if username == a.wantUsername && password == a.wantPassword {
		return nil
	}

	return errors.New("invalid credentials")
}

func (a *authRecorder) snapshot() []authCall {
	a.mu.Lock()
	defer a.mu.Unlock()

	out := make([]authCall, len(a.calls))
	copy(out, a.calls)
	return out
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

	if c.LastReply().Code != 250 || len(c.LastReply().Lines) < 4 {
		t.Fatalf("EHLO reply = %d with %d lines", c.LastReply().Code, len(c.LastReply().Lines))
	}

	hasEnhanced := false
	for _, line := range c.LastReply().Lines {
		if string(line.Text) == "ENHANCEDSTATUSCODES" {
			hasEnhanced = true
			break
		}
	}

	if !hasEnhanced {
		t.Fatalf("EHLO reply does not advertise ENHANCEDSTATUSCODES")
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
		Timeout:         2 * time.Second,
		MaxMessageSize:  16,
		MaxRecipients:   2,
		Handler:         handler,
		Disable8BITMIME: true,
		DisableDSN:      true,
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

	bigBody := append(bytes.Repeat([]byte("a"), 15), '\r', '\n')
	requireReplyCode(t, c.Data(bytes.NewReader(bigBody)), 552)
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

func TestLibraryServerInvalidHandlerReply(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	oldWriter := log.Writer()
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		log.SetOutput(oldWriter)
	})

	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout: 2 * time.Second,
		Handler: smtp.HandlerFunc(func(_ context.Context, env smtp.Envelope, data io.Reader) error {
			if _, err := io.Copy(io.Discard, data); err != nil {
				return err
			}

			switch string(env.From) {
			case "badcode@example.com":
				return &smtp.ReplyError{Code: 250, Text: "not an error code"}
			case "badtext@example.com":
				return &smtp.ReplyError{Code: 550, Text: "bad\r\nInjected: no"}
			case "nilreply@example.com":
				var err *smtp.ReplyError
				return err
			default:
				return nil
			}
		}),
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

	for _, from := range []string{"badcode@example.com", "badtext@example.com", "nilreply@example.com"} {
		err := c.SendMessage(&smtp.Message{
			From:       from,
			Recipients: []string{"r@example.com"},
			Body:       []byte("hello"),
		})
		requireReplyCode(t, err, 451)
	}

	logged := logBuf.String()
	if !strings.Contains(logged, "invalid handler ReplyError") {
		t.Fatalf("log output = %q, want invalid handler ReplyError diagnostics", logged)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

func TestLibraryServerSMTPExtensions(t *testing.T) {
	t.Run("enabled defaults", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: handler,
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

		for _, keyword := range []string{"8BITMIME", "SMTPUTF8", "DSN", "CHUNKING"} {
			if !c.Supports(keyword) {
				t.Fatalf("EHLO did not advertise %s", keyword)
			}
		}

		msg := &smtp.Message{
			From:       "пользователь@пример.рф",
			Recipients: []string{"получатель@пример.рф"},
			Subject:    "Привет",
			Body:       []byte("тело письма\r\n"),
		}
		if err := c.SendMessage(msg); err != nil {
			t.Fatalf("SendMessage UTF-8: %v", err)
		}

		messages := handler.snapshot()
		if len(messages) != 1 {
			t.Fatalf("captured messages = %d, want 1", len(messages))
		}

		if messages[0].From != msg.From || len(messages[0].Recipients) != 1 || messages[0].Recipients[0] != msg.Recipients[0] {
			t.Fatalf("captured envelope = %+v", messages[0])
		}

		if !bytes.Contains(messages[0].Data, []byte("Subject: Привет\r\n")) ||
			!bytes.Contains(messages[0].Data, []byte("тело письма\r\n")) {
			t.Fatalf("captured data = %q", messages[0].Data)
		}

		requireReplyCode(t, c.MailFrom("почта@пример.рф", nil), 553)
		if err := c.MailFrom("почта@пример.рф", []smtp.Parameter{{Key: []byte("SMTPUTF8")}}); err != nil {
			t.Fatalf("MailFrom UTF-8 with SMTPUTF8: %v", err)
		}

		if err := c.RcptTo("получатель@пример.рф", nil); err != nil {
			t.Fatalf("RcptTo UTF-8: %v", err)
		}

		if err := c.Rset(); err != nil {
			t.Fatalf("Rset: %v", err)
		}

		if err := c.MailFrom("a@example.com", nil); err != nil {
			t.Fatalf("MailFrom ASCII: %v", err)
		}

		requireReplyCode(t, c.RcptTo("получатель@пример.рф", nil), 553)
		if err := c.Rset(); err != nil {
			t.Fatalf("Rset: %v", err)
		}

		if err := c.MailFrom("a@example.com", []smtp.Parameter{
			{Key: []byte("RET"), Value: []byte("FULL"), HasValue: true},
			{Key: []byte("ENVID"), Value: []byte("env-1"), HasValue: true},
		}); err != nil {
			t.Fatalf("MailFrom DSN: %v", err)
		}

		if err := c.RcptTo("r@example.com", []smtp.Parameter{
			{Key: []byte("NOTIFY"), Value: []byte("SUCCESS,FAILURE"), HasValue: true},
			{Key: []byte("ORCPT"), Value: []byte("rfc822;orig@example.com"), HasValue: true},
		}); err != nil {
			t.Fatalf("RcptTo DSN: %v", err)
		}

		if err := c.Data(bytes.NewReader([]byte("hello\r\n"))); err != nil {
			t.Fatalf("Data DSN transaction: %v", err)
		}

		if err := c.Rset(); err != nil {
			t.Fatalf("Rset: %v", err)
		}

		mailCases := []struct {
			name   string
			params []smtp.Parameter
			code   int
		}{
			{"body 7bit", []smtp.Parameter{{Key: []byte("BODY"), Value: []byte("7BIT"), HasValue: true}}, 0},
			{"body 8bitmime", []smtp.Parameter{{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true}}, 0},
			{"body binarymime", []smtp.Parameter{{Key: []byte("BODY"), Value: []byte("BINARYMIME"), HasValue: true}}, 555},
			{"body invalid", []smtp.Parameter{{Key: []byte("BODY"), Value: []byte("BAD"), HasValue: true}}, 501},
			{"smtputf8 with value", []smtp.Parameter{{Key: []byte("SMTPUTF8"), Value: []byte("x"), HasValue: true}}, 501},
			{"smtputf8 duplicate", []smtp.Parameter{{Key: []byte("SMTPUTF8")}, {Key: []byte("SMTPUTF8")}}, 555},
			{"ret invalid", []smtp.Parameter{{Key: []byte("RET"), Value: []byte("BAD"), HasValue: true}}, 501},
			{"ret duplicate", []smtp.Parameter{
				{Key: []byte("RET"), Value: []byte("FULL"), HasValue: true},
				{Key: []byte("RET"), Value: []byte("HDRS"), HasValue: true},
			}, 555},
			{"envid no value", []smtp.Parameter{{Key: []byte("ENVID")}}, 501},
			{"unknown param", []smtp.Parameter{{Key: []byte("X-PARAM"), Value: []byte("1"), HasValue: true}}, 555},
		}

		for _, tc := range mailCases {
			t.Run(tc.name, func(t *testing.T) {
				err := c.MailFrom("a@example.com", tc.params)
				if tc.code == 0 {
					if err != nil {
						t.Fatalf("MailFrom: %v", err)
					}
				} else {
					requireReplyCode(t, err, tc.code)
				}

				if err := c.Rset(); err != nil {
					t.Fatalf("Rset: %v", err)
				}
			})
		}

		if err := c.MailFrom("a@example.com", nil); err != nil {
			t.Fatalf("MailFrom for RCPT checks: %v", err)
		}

		rcptCases := []struct {
			name   string
			params []smtp.Parameter
			code   int
		}{
			{"notify never combined", []smtp.Parameter{{Key: []byte("NOTIFY"), Value: []byte("NEVER,SUCCESS"), HasValue: true}}, 501},
			{"notify invalid", []smtp.Parameter{{Key: []byte("NOTIFY"), Value: []byte("BAD"), HasValue: true}}, 501},
			{"notify duplicate", []smtp.Parameter{
				{Key: []byte("NOTIFY"), Value: []byte("FAILURE"), HasValue: true},
				{Key: []byte("NOTIFY"), Value: []byte("DELAY"), HasValue: true},
			}, 555},
			{"orcpt invalid", []smtp.Parameter{{Key: []byte("ORCPT"), Value: []byte("bad"), HasValue: true}}, 501},
			{"unknown rcpt param", []smtp.Parameter{{Key: []byte("X-PARAM"), Value: []byte("1"), HasValue: true}}, 555},
		}

		for _, tc := range rcptCases {
			t.Run(tc.name, func(t *testing.T) {
				requireReplyCode(t, c.RcptTo("r@example.com", tc.params), tc.code)
			})
		}

		if err := c.Rset(); err != nil {
			t.Fatalf("Rset: %v", err)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("disabled", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:         2 * time.Second,
			Disable8BITMIME: true,
			DisableSMTPUTF8: true,
			DisableDSN:      true,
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

		for _, keyword := range []string{"8BITMIME", "SMTPUTF8", "DSN"} {
			if c.Supports(keyword) {
				t.Fatalf("EHLO advertised disabled %s", keyword)
			}
		}

		requireReplyCode(t, c.MailFrom("a@example.com", []smtp.Parameter{
			{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true},
		}), 555)
		requireReplyCode(t, c.MailFrom("a@example.com", []smtp.Parameter{
			{Key: []byte("RET"), Value: []byte("FULL"), HasValue: true},
		}), 555)
		requireReplyCode(t, c.MailFrom("a@example.com", []smtp.Parameter{
			{Key: []byte("SMTPUTF8")},
		}), 555)
		requireReplyCode(t, c.MailFrom("почта@пример.рф", nil), 553)

		if err := c.MailFrom("a@example.com", nil); err != nil {
			t.Fatalf("MailFrom: %v", err)
		}

		requireReplyCode(t, c.RcptTo("r@example.com", []smtp.Parameter{
			{Key: []byte("NOTIFY"), Value: []byte("FAILURE"), HasValue: true},
		}), 555)

		if err := c.RcptTo("r@example.com", nil); err != nil {
			t.Fatalf("RcptTo: %v", err)
		}

		if err := c.Rset(); err != nil {
			t.Fatalf("Rset: %v", err)
		}

		err := c.SendMessage(&smtp.Message{
			From:       "a@example.com",
			Recipients: []string{"r@example.com"},
			Subject:    "Привет",
			Body:       []byte("hello"),
		})
		if !errors.Is(err, smtp.ErrUnsupported) {
			t.Fatalf("SendMessage UTF-8 subject = %v, want ErrUnsupported", err)
		}

		err = c.SendMessage(&smtp.Message{
			From:       "a@example.com",
			Recipients: []string{"r@example.com"},
			Body:       []byte("тело"),
		})
		if !errors.Is(err, smtp.ErrUnsupported) {
			t.Fatalf("SendMessage 8-bit body = %v, want ErrUnsupported", err)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})
}

func TestLibraryClientDataAbort(t *testing.T) {
	t.Run("reader error after one line poisons client", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: handler,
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

		readerErr := errors.New("source reader failed")
		err := c.Data(&readerThenError{
			data: []byte("Subject: test\r\n\r\nhello\r\n"),
			err:  readerErr,
		})
		if !errors.Is(err, readerErr) {
			t.Fatalf("Data error = %v, want original reader error", err)
		}

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after aborted DATA = %v, want ErrInvalidArgument", err)
		}

		serverErr := waitRunnerDone(t, runner.done)
		if !errors.Is(serverErr, io.ErrUnexpectedEOF) {
			t.Fatalf("ServeConn error = %v, want io.ErrUnexpectedEOF", serverErr)
		}

		if got := len(handler.snapshot()); got != 0 {
			t.Fatalf("captured messages = %d, want 0", got)
		}
	})

	t.Run("error before 354 keeps session synchronized", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if err := writeScriptReply(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT ", "DATA"} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "DATA":
						if err := writeScriptReply(conn, "451 4.3.0 try later\r\n"); err != nil {
							return err
						}
					default:
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					}
				}

				if err := readScriptLine(br, "NOOP"); err != nil {
					return err
				}

				if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "QUIT"); err != nil {
					return err
				}

				return writeScriptReply(conn, "221 2.0.0 bye\r\n")
			},
		}
		go server.run()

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

		requireReplyCode(t, c.Data(bytes.NewReader([]byte("hello\r\n"))), 451)

		if err := c.Noop(); err != nil {
			t.Fatalf("Noop after DATA rejection: %v", err)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})

	t.Run("lost final reply is ErrDeliveryUnknown and poisons", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if err := writeScriptReply(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT ", "DATA"} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "DATA":
						if err := writeScriptReply(conn, "354 go\r\n"); err != nil {
							return err
						}
					default:
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					}
				}

				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return err
					}

					if line == ".\r\n" {
						return nil
					}
				}
			},
		}
		go server.run()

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

		err := c.Data(bytes.NewReader([]byte("hello\r\n")))
		if !errors.Is(err, smtp.ErrDeliveryUnknown) {
			t.Fatalf("Data error = %v, want ErrDeliveryUnknown", err)
		}

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after unknown delivery = %v, want ErrInvalidArgument", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})

	t.Run("421 after DATA closes client", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if err := writeScriptReply(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT ", "DATA"} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "DATA":
						if err := writeScriptReply(conn, "354 go\r\n"); err != nil {
							return err
						}
					default:
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					}
				}

				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return err
					}

					if line == ".\r\n" {
						break
					}
				}

				return writeScriptReply(conn, "421 4.4.2 closing\r\n")
			},
		}
		go server.run()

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

		requireReplyCode(t, c.Data(bytes.NewReader([]byte("hello\r\n"))), 421)

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after 421 = %v, want ErrInvalidArgument", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})
}

func TestLibraryClientServerBDAT(t *testing.T) {
	t.Run("client multiple chunks and empty body", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: handler,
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

		if !c.Supports("CHUNKING") {
			t.Fatal("EHLO did not advertise CHUNKING")
		}

		body := []byte(".leading dot\r\nsecond line\r\nraw bytes\xff")
		if err := c.SendBDAT("a@example.com", []string{"r@example.com"}, &chunkReader{data: body, max: 3}); err != nil {
			t.Fatalf("SendBDAT: %v", err)
		}

		if err := c.SendBDAT("a@example.com", []string{"r@example.com"}, bytes.NewReader(nil)); err != nil {
			t.Fatalf("SendBDAT empty: %v", err)
		}

		messages := handler.snapshot()
		if len(messages) != 2 {
			t.Fatalf("captured messages = %d, want 2", len(messages))
		}

		if !bytes.Equal(messages[0].Data, body) {
			t.Fatalf("BDAT data = %q, want %q", messages[0].Data, body)
		}

		if len(messages[1].Data) != 0 {
			t.Fatalf("empty BDAT data = %q", messages[1].Data)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("raw chunk sequence and sequence errors", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: handler,
		})
		runner := &serveConnRunner{
			srv:  srv,
			conn: serverConn,
			done: make(chan error, 1),
		}
		go runner.run(context.Background())

		raw := newTestClient(clientConn)
		if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
		}

		ehlo := smtp.Command{Command: []byte("EHLO"), Argument: []byte("client")}
		if err := raw.sendCommandAndRead(&ehlo); err != nil || raw.reply.Code != 250 {
			t.Fatalf("EHLO: (%v, %d)", err, raw.reply.Code)
		}

		bdatBeforeMail := smtp.Command{Command: []byte("BDAT"), Argument: []byte("5 LAST")}
		if err := raw.sendCommandAndRead(&bdatBeforeMail); err != nil || raw.reply.Code != 503 {
			t.Fatalf("BDAT before MAIL: (%v, %d)", err, raw.reply.Code)
		}

		mail := smtp.Command{Command: []byte("MAIL"), Path: []byte("a@example.com")}
		if err := raw.sendCommandAndRead(&mail); err != nil || raw.reply.Code != 250 {
			t.Fatalf("MAIL: (%v, %d)", err, raw.reply.Code)
		}

		rcpt := smtp.Command{Command: []byte("RCPT"), Path: []byte("r@example.com")}
		if err := raw.sendCommandAndRead(&rcpt); err != nil || raw.reply.Code != 250 {
			t.Fatalf("RCPT: (%v, %d)", err, raw.reply.Code)
		}

		if err := raw.writeAll([]byte("BDAT 3\r\nabc")); err != nil {
			t.Fatalf("write first chunk: %v", err)
		}

		if err := raw.readReply(); err != nil || raw.reply.Code != 250 {
			t.Fatalf("first chunk reply: (%v, %d)", err, raw.reply.Code)
		}

		if err := raw.sendCommandAndRead(&rcpt); err != nil || raw.reply.Code != 503 {
			t.Fatalf("RCPT after BDAT: (%v, %d)", err, raw.reply.Code)
		}

		data := smtp.Command{Command: []byte("DATA")}
		if err := raw.sendCommandAndRead(&data); err != nil || raw.reply.Code != 503 {
			t.Fatalf("DATA after BDAT: (%v, %d)", err, raw.reply.Code)
		}

		if err := raw.writeAll([]byte("BDAT 2 LAST\r\nde")); err != nil {
			t.Fatalf("write last chunk: %v", err)
		}

		if err := raw.readReply(); err != nil || raw.reply.Code != 250 {
			t.Fatalf("last chunk reply: (%v, %d)", err, raw.reply.Code)
		}

		messages := handler.snapshot()
		if len(messages) != 1 || string(messages[0].Data) != "abcde" {
			t.Fatalf("captured messages = %+v", messages)
		}

		quit := smtp.Command{Command: []byte("QUIT")}
		if err := raw.sendCommandAndRead(&quit); err != nil || raw.reply.Code != 221 {
			t.Fatalf("QUIT: (%v, %d)", err, raw.reply.Code)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("disconnect mid chunk does not accept message", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: handler,
		})
		runner := &serveConnRunner{
			srv:  srv,
			conn: serverConn,
			done: make(chan error, 1),
		}
		go runner.run(context.Background())

		raw := newTestClient(clientConn)
		if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
		}

		ehlo := smtp.Command{Command: []byte("EHLO"), Argument: []byte("client")}
		if err := raw.sendCommandAndRead(&ehlo); err != nil || raw.reply.Code != 250 {
			t.Fatalf("EHLO: (%v, %d)", err, raw.reply.Code)
		}

		mail := smtp.Command{Command: []byte("MAIL"), Path: []byte("a@example.com")}
		if err := raw.sendCommandAndRead(&mail); err != nil || raw.reply.Code != 250 {
			t.Fatalf("MAIL: (%v, %d)", err, raw.reply.Code)
		}

		rcpt := smtp.Command{Command: []byte("RCPT"), Path: []byte("r@example.com")}
		if err := raw.sendCommandAndRead(&rcpt); err != nil || raw.reply.Code != 250 {
			t.Fatalf("RCPT: (%v, %d)", err, raw.reply.Code)
		}

		if err := raw.writeAll([]byte("BDAT 10\r\nabc")); err != nil {
			t.Fatalf("write partial chunk: %v", err)
		}

		if err := raw.close(); err != nil {
			t.Fatalf("close client: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("ServeConn returned nil after truncated BDAT chunk")
		}

		if got := len(handler.snapshot()); got != 0 {
			t.Fatalf("captured messages = %d, want 0", got)
		}
	})

	t.Run("message size exceeded", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:        2 * time.Second,
			MaxMessageSize: 5,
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

		err := c.SendBDAT("a@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("123456")))
		requireReplyCode(t, err, 552)

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo after RSET recovery: %v", err)
		}

		if err := c.SendBDAT("a@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("12345"))); err != nil {
			t.Fatalf("SendBDAT within limit: %v", err)
		}

		messages := handler.snapshot()
		if len(messages) != 1 || string(messages[0].Data) != "12345" {
			t.Fatalf("captured messages = %+v", messages)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})
}

func TestLibraryClientServerAuth(t *testing.T) {
	serverTLS, clientTLS := newTestTLSConfigs(t)

	t.Run("PLAIN over TLS with RequireAuth", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		auth := &authRecorder{wantUsername: "user", wantPassword: "secret"}
		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:       2 * time.Second,
			TLSConfig:     serverTLS,
			Authenticator: auth,
			RequireAuth:   true,
			Handler:       handler,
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

		if !c.Supports("AUTH") {
			t.Fatal("EHLO did not advertise AUTH")
		}

		authParams := ""
		for _, capability := range c.Capabilities() {
			if capability.Keyword == "AUTH" {
				authParams = capability.Params
			}
		}

		if authParams != "PLAIN LOGIN" {
			t.Fatalf("AUTH params = %q, want PLAIN LOGIN", authParams)
		}

		if err := c.StartTLS(clientTLS); err != nil {
			t.Fatalf("StartTLS: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo after TLS: %v", err)
		}

		if !c.Supports("AUTH") {
			t.Fatal("EHLO after TLS did not advertise AUTH")
		}

		requireReplyCode(t, c.MailFrom("a@example.com", nil), 530)

		if err := c.AuthPlain("user", "secret"); err != nil {
			t.Fatalf("AuthPlain: %v", err)
		}

		calls := auth.snapshot()
		if len(calls) != 1 || calls[0] != (authCall{mechanism: "PLAIN", username: "user", password: "secret"}) {
			t.Fatalf("auth calls = %+v", calls)
		}

		requireReplyCode(t, c.AuthPlain("user", "secret"), 503)

		if err := c.SendMessage(&smtp.Message{
			From:       "a@example.com",
			Recipients: []string{"r@example.com"},
			Body:       []byte("hello"),
		}); err != nil {
			t.Fatalf("SendMessage after AUTH: %v", err)
		}

		if got := len(handler.snapshot()); got != 1 {
			t.Fatalf("captured messages = %d, want 1", got)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("LOGIN failure and success", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		auth := &authRecorder{wantUsername: "user", wantPassword: "secret"}
		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:       2 * time.Second,
			Authenticator: auth,
			RequireAuth:   true,
			Handler:       handler,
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

		requireReplyCode(t, c.AuthLogin("user", "wrong"), 535)
		requireReplyCode(t, c.MailFrom("a@example.com", nil), 530)

		if err := c.AuthLogin("user", "secret"); err != nil {
			t.Fatalf("AuthLogin: %v", err)
		}

		calls := auth.snapshot()
		if len(calls) != 2 ||
			calls[0] != (authCall{mechanism: "LOGIN", username: "user", password: "wrong"}) ||
			calls[1] != (authCall{mechanism: "LOGIN", username: "user", password: "secret"}) {
			t.Fatalf("auth calls = %+v", calls)
		}

		if err := c.SendMessage(&smtp.Message{
			From:       "a@example.com",
			Recipients: []string{"r@example.com"},
			Body:       []byte("hello"),
		}); err != nil {
			t.Fatalf("SendMessage after LOGIN: %v", err)
		}

		if got := len(handler.snapshot()); got != 1 {
			t.Fatalf("captured messages = %d, want 1", got)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("not configured", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})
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

		if c.Supports("AUTH") {
			t.Fatal("server without Authenticator advertised AUTH")
		}

		requireReplyCode(t, c.AuthPlain("user", "secret"), 502)
		if err := c.Noop(); err != nil {
			t.Fatalf("Noop after AUTH rejection: %v", err)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})
}

func TestLibraryClientServerStartTLS(t *testing.T) {
	serverTLS, clientTLS := newTestTLSConfigs(t)

	t.Run("upgrade and state reset", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:   2 * time.Second,
			TLSConfig: serverTLS,
			Handler:   handler,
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

		startTLSCmd := smtp.Command{Command: []byte("STARTTLS")}
		if err := c.Exec(&startTLSCmd); err != nil {
			t.Fatalf("STARTTLS before EHLO: %v", err)
		}

		if c.LastReply().Code != 503 {
			t.Fatalf("STARTTLS before EHLO reply = %d, want 503", c.LastReply().Code)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		if !c.Supports("STARTTLS") {
			t.Fatal("EHLO did not advertise STARTTLS")
		}

		if err := c.StartTLS(clientTLS); err != nil {
			t.Fatalf("StartTLS: %v", err)
		}

		if len(c.Capabilities()) != 0 || c.Supports("STARTTLS") {
			t.Fatal("StartTLS did not clear capabilities")
		}

		if err := c.StartTLS(clientTLS); !errors.Is(err, smtp.ErrStartTLSUnavailable) {
			t.Fatalf("second StartTLS = %v, want ErrStartTLSUnavailable", err)
		}

		requireReplyCode(t, c.MailFrom("a@example.com", nil), 503)

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo after TLS: %v", err)
		}

		if c.Supports("STARTTLS") {
			t.Fatal("EHLO after TLS still advertises STARTTLS")
		}

		if !c.Supports("SIZE") {
			t.Fatal("EHLO after TLS lost other capabilities")
		}

		if err := c.Exec(&startTLSCmd); err != nil {
			t.Fatalf("repeated STARTTLS: %v", err)
		}

		if c.LastReply().Code != 503 {
			t.Fatalf("repeated STARTTLS reply = %d, want 503", c.LastReply().Code)
		}

		err := c.SendMessage(&smtp.Message{
			From:       "a@example.com",
			Recipients: []string{"r@example.com"},
			Subject:    "tls",
			Body:       []byte("secure hello"),
		})
		if err != nil {
			t.Fatalf("SendMessage over TLS: %v", err)
		}

		if got := len(handler.snapshot()); got != 1 {
			t.Fatalf("captured messages = %d, want 1", got)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("not advertised", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})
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

		if c.Supports("STARTTLS") {
			t.Fatal("server without TLSConfig advertised STARTTLS")
		}

		if err := c.StartTLS(clientTLS); !errors.Is(err, smtp.ErrStartTLSUnavailable) {
			t.Fatalf("StartTLS = %v, want ErrStartTLSUnavailable", err)
		}

		if err := c.Noop(); err != nil {
			t.Fatalf("Noop after refused StartTLS: %v", err)
		}

		startTLSCmd := smtp.Command{Command: []byte("STARTTLS")}
		if err := c.Exec(&startTLSCmd); err != nil {
			t.Fatalf("Exec STARTTLS: %v", err)
		}

		if c.LastReply().Code != 502 {
			t.Fatalf("STARTTLS reply = %d, want 502", c.LastReply().Code)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("handshake failure closes connection", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:   2 * time.Second,
			TLSConfig: serverTLS,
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

		badTLS := &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    x509.NewCertPool(),
			ServerName: "localhost",
		}
		if err := c.StartTLS(badTLS); err == nil {
			t.Fatal("StartTLS with untrusted certificate returned nil")
		}

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after handshake failure = %v, want ErrInvalidArgument", err)
		}

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("ServeConn returned nil after handshake failure")
		}
	})
}

func TestLibraryClientEhloCapabilities(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout:        2 * time.Second,
		MaxMessageSize: 2048,
		Handler:        &captureHandler{},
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

	for _, keyword := range []string{"SIZE", "size", "PIPELINING", "ENHANCEDSTATUSCODES", "HELP"} {
		if !c.Supports(keyword) {
			t.Fatalf("Supports(%q) = false", keyword)
		}
	}

	if c.Supports("STARTTLS") {
		t.Fatal("Supports(STARTTLS) = true")
	}

	var sizeParams string
	for _, capability := range c.Capabilities() {
		if capability.Keyword == "SIZE" {
			sizeParams = capability.Params
		}
	}

	if sizeParams != "2048" {
		t.Fatalf("SIZE params = %q, want 2048", sizeParams)
	}

	if err := c.Noop(); err != nil {
		t.Fatalf("Noop: %v", err)
	}

	if !c.Supports("PIPELINING") {
		t.Fatal("capabilities did not survive next reply")
	}

	caps := c.Capabilities()
	if len(caps) == 0 {
		t.Fatal("Capabilities() returned empty slice")
	}

	caps[0].Keyword = "MUTATED"
	if c.Capabilities()[0].Keyword == "MUTATED" {
		t.Fatal("Capabilities() returned internal slice")
	}

	if err := c.Rset(); err != nil {
		t.Fatalf("Rset: %v", err)
	}

	if len(c.Capabilities()) != 0 || c.Supports("PIPELINING") {
		t.Fatal("RSET did not clear capabilities")
	}

	if err := c.Ehlo("client"); err != nil {
		t.Fatalf("Ehlo second: %v", err)
	}

	if !c.Supports("SIZE") {
		t.Fatal("second EHLO did not populate capabilities")
	}

	if err := c.Helo("client"); err != nil {
		t.Fatalf("Helo: %v", err)
	}

	if len(c.Capabilities()) != 0 || c.Supports("SIZE") {
		t.Fatal("HELO did not clear capabilities")
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

func TestLibraryClientEhloCapabilitiesParsing(t *testing.T) {
	t.Run("single line", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if err := writeScriptReply(conn, "220 test\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "EHLO "); err != nil {
					return err
				}

				if err := writeScriptReply(conn, "250 test.example\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "QUIT"); err != nil {
					return err
				}

				return writeScriptReply(conn, "221 2.0.0 bye\r\n")
			},
		}
		go server.run()

		c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
		if err := c.ReadGreeting(); err != nil {
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		if got := c.Capabilities(); got != nil {
			t.Fatalf("single-line EHLO capabilities = %v, want nil", got)
		}

		if c.Supports("PIPELINING") {
			t.Fatal("single-line EHLO advertised PIPELINING")
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})

	t.Run("multiline duplicates unknown and failed ehlo", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if err := writeScriptReply(conn, "220 test\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "EHLO "); err != nil {
					return err
				}

				if err := writeScriptReply(conn,
					"250-test.example\r\n"+
						"250-size 42\r\n"+
						"250-SIZE 99\r\n"+
						"250-X-UNKNOWN foo bar\r\n"+
						"250 AUTH PLAIN LOGIN\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "RSET"); err != nil {
					return err
				}

				if err := writeScriptReply(conn, "250 2.0.0 reset\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "EHLO "); err != nil {
					return err
				}

				if err := writeScriptReply(conn, "500 5.5.1 broken\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "QUIT"); err != nil {
					return err
				}

				return writeScriptReply(conn, "221 2.0.0 bye\r\n")
			},
		}
		go server.run()

		c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
		if err := c.ReadGreeting(); err != nil {
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		if !c.Supports("SIZE") || !c.Supports("size") || !c.Supports("AUTH") || !c.Supports("X-UNKNOWN") {
			t.Fatal("missing expected capabilities")
		}

		if c.Supports("PIPELINING") {
			t.Fatal("unexpected PIPELINING capability")
		}

		caps := c.Capabilities()
		if len(caps) != 3 {
			t.Fatalf("capabilities = %v, want 3 entries", caps)
		}

		if caps[0] != (smtp.Capability{Keyword: "SIZE", Params: "42"}) {
			t.Fatalf("first capability = %+v, want SIZE 42", caps[0])
		}

		if caps[1] != (smtp.Capability{Keyword: "X-UNKNOWN", Params: "foo bar"}) {
			t.Fatalf("second capability = %+v, want X-UNKNOWN foo bar", caps[1])
		}

		if caps[2] != (smtp.Capability{Keyword: "AUTH", Params: "PLAIN LOGIN"}) {
			t.Fatalf("third capability = %+v, want AUTH PLAIN LOGIN", caps[2])
		}

		if err := c.Rset(); err != nil {
			t.Fatalf("Rset: %v", err)
		}

		if len(c.Capabilities()) != 0 || c.Supports("SIZE") {
			t.Fatal("RSET did not clear capabilities")
		}

		err := c.Ehlo("client")
		requireReplyCode(t, err, 500)
		if len(c.Capabilities()) != 0 || c.Supports("SIZE") {
			t.Fatal("failed EHLO left stale capabilities")
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})
}

func TestLibraryServerTruncatedData(t *testing.T) {
	cases := []struct {
		name    string
		handler smtp.MessageHandler
		data    []byte
	}{
		{"handler before data", &captureHandler{}, nil},
		{"handler after CR", &captureHandler{}, []byte("hello\r")},
		{"handler mid terminator", &captureHandler{}, []byte("hello\r\n.\r")},
		{"drain path without handler", nil, []byte("hello\r\n")},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			t.Cleanup(func() {
				closeTestConn(t, serverConn)
				closeTestConn(t, clientConn)
			})

			handler, ok := tc.handler.(*captureHandler)
			if tc.handler != nil && !ok {
				t.Fatal("test handler must be *captureHandler or nil")
			}

			srv := smtp.NewServer(smtp.ServerConfig{
				Timeout: 2 * time.Second,
				Handler: tc.handler,
			})
			runner := &serveConnRunner{
				srv:  srv,
				conn: serverConn,
				done: make(chan error, 1),
			}
			go runner.run(context.Background())

			raw := newTestClient(clientConn)
			if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
				t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
			}

			for _, cmd := range []*smtp.Command{
				{Command: []byte("EHLO"), Argument: []byte("client")},
				{Command: []byte("MAIL"), Path: []byte("a@example.com")},
				{Command: []byte("RCPT"), Path: []byte("r@example.com")},
				{Command: []byte("DATA")},
			} {
				if err := raw.sendCommandAndRead(cmd); err != nil {
					t.Fatalf("command %q: %v", cmd.Command, err)
				}
			}

			if raw.reply.Code != 354 {
				t.Fatalf("DATA reply = %d, want 354", raw.reply.Code)
			}

			if len(tc.data) > 0 {
				if err := raw.writeAll(tc.data); err != nil {
					t.Fatalf("write partial DATA: %v", err)
				}
			}

			if err := raw.close(); err != nil {
				t.Fatalf("close client: %v", err)
			}

			err := waitRunnerDone(t, runner.done)
			if !errors.Is(err, io.ErrUnexpectedEOF) {
				t.Fatalf("ServeConn error = %v, want io.ErrUnexpectedEOF", err)
			}

			if handler != nil {
				if got := len(handler.snapshot()); got != 0 {
					t.Fatalf("captured messages = %d, want 0", got)
				}
			}
		})
	}

	t.Run("complete DATA control", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: handler,
		})
		runner := &serveConnRunner{
			srv:  srv,
			conn: serverConn,
			done: make(chan error, 1),
		}
		go runner.run(context.Background())

		raw := newTestClient(clientConn)
		if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
		}

		for _, cmd := range []*smtp.Command{
			{Command: []byte("EHLO"), Argument: []byte("client")},
			{Command: []byte("MAIL"), Path: []byte("a@example.com")},
			{Command: []byte("RCPT"), Path: []byte("r@example.com")},
			{Command: []byte("DATA")},
		} {
			if err := raw.sendCommandAndRead(cmd); err != nil {
				t.Fatalf("command %q: %v", cmd.Command, err)
			}
		}

		if raw.reply.Code != 354 {
			t.Fatalf("DATA reply = %d, want 354", raw.reply.Code)
		}

		if err := raw.writeAll([]byte("hello\r\n.\r\n")); err != nil {
			t.Fatalf("write complete DATA: %v", err)
		}

		if err := raw.readReply(); err != nil || raw.reply.Code != 250 {
			t.Fatalf("DATA final reply: (%v, %d)", err, raw.reply.Code)
		}

		quit := smtp.Command{Command: []byte("QUIT")}
		if err := raw.sendCommandAndRead(&quit); err != nil || raw.reply.Code != 221 {
			t.Fatalf("QUIT: (%v, %d)", err, raw.reply.Code)
		}

		messages := handler.snapshot()
		if len(messages) != 1 || string(messages[0].Data) != "hello\r\n" {
			t.Fatalf("captured messages = %+v", messages)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})
}

func TestLibraryServerRFC2920Pipelining(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	handler := &captureHandler{}
	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout: 2 * time.Second,
		Handler: handler,
	})
	runner := &serveConnRunner{
		srv:  srv,
		conn: serverConn,
		done: make(chan error, 1),
	}
	go runner.run(context.Background())

	raw := newTestClient(clientConn)
	if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
		t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
	}

	ehlo := smtp.Command{Command: []byte("EHLO"), Argument: []byte("client")}
	if err := raw.sendCommandAndRead(&ehlo); err != nil || raw.reply.Code != 250 {
		t.Fatalf("EHLO: (%v, %d)", err, raw.reply.Code)
	}

	group := []byte("MAIL FROM:<a@example.com>\r\nRCPT TO:<r@example.com>\r\nDATA\r\n")
	if err := raw.writeAll(group); err != nil {
		t.Fatalf("write pipelined group: %v", err)
	}

	for i, want := range []int{250, 250, 354} {
		if err := raw.readReply(); err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}

		if raw.reply.Code != want {
			t.Fatalf("reply %d = %d, want %d", i, raw.reply.Code, want)
		}
	}

	if err := raw.writeAll([]byte("Subject: pipelined\r\n\r\nhello\r\n.\r\n")); err != nil {
		t.Fatalf("write DATA body: %v", err)
	}

	if err := raw.readReply(); err != nil || raw.reply.Code != 250 {
		t.Fatalf("DATA final reply: (%v, %d)", err, raw.reply.Code)
	}

	quit := smtp.Command{Command: []byte("QUIT")}
	if err := raw.sendCommandAndRead(&quit); err != nil || raw.reply.Code != 221 {
		t.Fatalf("QUIT: (%v, %d)", err, raw.reply.Code)
	}

	messages := handler.snapshot()
	if len(messages) != 1 || string(messages[0].Data) != "Subject: pipelined\r\n\r\nhello\r\n" {
		t.Fatalf("captured messages = %+v", messages)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

func TestLibraryClientPipelining(t *testing.T) {
	t.Run("SendPipelined and Pipeline QUIT batch", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		handler := &captureHandler{}
		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: handler,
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

		if !c.Supports("PIPELINING") {
			t.Fatal("EHLO did not advertise PIPELINING")
		}

		body := []byte("Subject: pipelined\r\n\r\nhello\r\n")
		if err := c.SendPipelined("a@example.com", []string{"r1@example.com", "r2@example.com"}, bytes.NewReader(body)); err != nil {
			t.Fatalf("SendPipelined: %v", err)
		}

		messages := handler.snapshot()
		if len(messages) != 1 || len(messages[0].Recipients) != 2 || !bytes.Equal(messages[0].Data, body) {
			t.Fatalf("captured messages = %+v", messages)
		}

		if _, err := c.Pipeline(nil); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Pipeline(nil) = %v, want ErrInvalidArgument", err)
		}

		codes, err := c.Pipeline(
			&smtp.Command{Command: []byte("NOOP")},
			&smtp.Command{Command: []byte("NOOP")},
			&smtp.Command{Command: []byte("QUIT")},
		)
		if err != nil {
			t.Fatalf("Pipeline: %v", err)
		}

		wantCodes := []int{250, 250, 221}
		if !slices.Equal(codes, wantCodes) {
			t.Fatalf("Pipeline codes = %v, want %v", codes, wantCodes)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})

	t.Run("partial RCPT rejection closes connection", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:       2 * time.Second,
			MaxRecipients: 1,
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

		err := c.SendPipelined("a@example.com", []string{"r1@example.com", "r2@example.com"}, bytes.NewReader([]byte("hello\r\n")))
		requireReplyCode(t, err, 452)

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after partial pipelined rejection = %v, want ErrInvalidArgument", err)
		}

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("ServeConn returned nil after client aborted pipelined DATA")
		}
	})
}

func TestLibraryServerTimeoutsAndLimits(t *testing.T) {
	t.Run("session timeout sends 421 and beats per-op timeout", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:        2 * time.Second,
			SessionTimeout: 100 * time.Millisecond,
		})
		runner := &serveConnRunner{
			srv:  srv,
			conn: serverConn,
			done: make(chan error, 1),
		}
		go runner.run(context.Background())

		raw := newTestClient(clientConn)
		if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
		}

		if err := raw.writeAll([]byte("NO")); err != nil {
			t.Fatalf("write partial command: %v", err)
		}

		if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}

		start := time.Now()
		if err := raw.readReply(); err != nil {
			t.Fatalf("read timeout reply: %v", err)
		}

		if raw.reply.Code != 421 {
			t.Fatalf("timeout reply = %d, want 421", raw.reply.Code)
		}

		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("session timeout took %v, want well below per-op timeout", elapsed)
		}

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("ServeConn returned nil after session timeout")
		}
	})

	t.Run("transaction timeout", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:            2 * time.Second,
			TransactionTimeout: 100 * time.Millisecond,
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

		if err := c.ReadReply(); err != nil {
			t.Fatalf("ReadReply timeout: %v", err)
		}

		if c.LastReply().Code != 421 {
			t.Fatalf("transaction timeout reply = %d, want 421", c.LastReply().Code)
		}

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("ServeConn returned nil after transaction timeout")
		}
	})

	t.Run("DATA timeout", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:     2 * time.Second,
			DataTimeout: 100 * time.Millisecond,
		})
		runner := &serveConnRunner{
			srv:  srv,
			conn: serverConn,
			done: make(chan error, 1),
		}
		go runner.run(context.Background())

		raw := newTestClient(clientConn)
		if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
		}

		for _, cmd := range []*smtp.Command{
			{Command: []byte("EHLO"), Argument: []byte("client")},
			{Command: []byte("MAIL"), Path: []byte("a@example.com")},
			{Command: []byte("RCPT"), Path: []byte("r@example.com")},
			{Command: []byte("DATA")},
		} {
			if err := raw.sendCommandAndRead(cmd); err != nil {
				t.Fatalf("command %q: %v", cmd.Command, err)
			}
		}

		if raw.reply.Code != 354 {
			t.Fatalf("DATA reply = %d, want 354", raw.reply.Code)
		}

		if err := raw.writeAll([]byte("partial\r\n")); err != nil {
			t.Fatalf("write partial DATA: %v", err)
		}

		if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}

		if err := raw.readReply(); err != nil {
			t.Fatalf("read DATA timeout reply: %v", err)
		}

		if raw.reply.Code != 421 {
			t.Fatalf("DATA timeout reply = %d, want 421", raw.reply.Code)
		}

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("ServeConn returned nil after DATA timeout")
		}
	})

	t.Run("drain timeout after MaxMessageSize", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:        2 * time.Second,
			MaxMessageSize: 10,
			DrainTimeout:   100 * time.Millisecond,
		})
		runner := &serveConnRunner{
			srv:  srv,
			conn: serverConn,
			done: make(chan error, 1),
		}
		go runner.run(context.Background())

		raw := newTestClient(clientConn)
		if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
		}

		for _, cmd := range []*smtp.Command{
			{Command: []byte("EHLO"), Argument: []byte("client")},
			{Command: []byte("MAIL"), Path: []byte("a@example.com")},
			{Command: []byte("RCPT"), Path: []byte("r@example.com")},
			{Command: []byte("DATA")},
		} {
			if err := raw.sendCommandAndRead(cmd); err != nil {
				t.Fatalf("command %q: %v", cmd.Command, err)
			}
		}

		if raw.reply.Code != 354 {
			t.Fatalf("DATA reply = %d, want 354", raw.reply.Code)
		}

		if err := raw.writeAll([]byte("01234567890")); err != nil {
			t.Fatalf("write oversized partial DATA: %v", err)
		}

		if err := clientConn.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatalf("SetReadDeadline: %v", err)
		}

		if err := raw.readReply(); err != nil {
			t.Fatalf("read drain timeout reply: %v", err)
		}

		if raw.reply.Code != 421 {
			t.Fatalf("drain timeout reply = %d, want 421", raw.reply.Code)
		}

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("ServeConn returned nil after drain timeout")
		}
	})

	t.Run("MaxConnections rejects excess", func(t *testing.T) {
		var lc net.ListenConfig
		ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout:        2 * time.Second,
			MaxConnections: 1,
		})
		ctx, cancel := context.WithCancel(context.Background())
		runner := &serveRunner{
			srv:  srv,
			ln:   ln,
			done: make(chan error, 1),
		}
		go runner.run(ctx)

		dialer := net.Dialer{Timeout: time.Second}
		conn1, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			cancel()
			t.Fatalf("Dial first: %v", err)
		}
		t.Cleanup(func() {
			closeTestConn(t, conn1)
		})

		c1 := smtp.NewClient(conn1, smtp.ClientConfig{Timeout: time.Second})
		if err = c1.ReadGreeting(); err != nil {
			cancel()
			t.Fatalf("first greeting: %v", err)
		}

		conn2, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			cancel()
			t.Fatalf("Dial second: %v", err)
		}
		t.Cleanup(func() {
			closeTestConn(t, conn2)
		})

		if err := conn2.SetReadDeadline(time.Now().Add(2 * time.Second)); err != nil {
			cancel()
			t.Fatalf("SetReadDeadline: %v", err)
		}

		raw2 := newTestClient(conn2)
		if err := raw2.readReply(); err != nil {
			cancel()
			t.Fatalf("second connection reply: %v", err)
		}

		if raw2.reply.Code != 421 {
			cancel()
			t.Fatalf("second connection reply = %d, want 421", raw2.reply.Code)
		}

		if err := c1.Quit(); err != nil {
			cancel()
			t.Fatalf("first Quit: %v", err)
		}

		cancel()
		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("Serve: %v", err)
		}
	})

	t.Run("temporary Accept errors retry", func(t *testing.T) {
		var lc net.ListenConfig
		ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("Listen: %v", err)
		}

		flaky := &flakyListener{Listener: ln, remaining: 2}
		srv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})
		ctx, cancel := context.WithCancel(context.Background())
		runner := &serveRunner{
			srv:  srv,
			ln:   flaky,
			done: make(chan error, 1),
		}
		go runner.run(ctx)

		dialer := net.Dialer{Timeout: time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			cancel()
			t.Fatalf("Dial: %v", err)
		}
		t.Cleanup(func() {
			closeTestConn(t, conn)
		})

		c := smtp.NewClient(conn, smtp.ClientConfig{Timeout: time.Second})
		if err := c.ReadGreeting(); err != nil {
			cancel()
			t.Fatalf("ReadGreeting after transient Accept errors: %v", err)
		}

		if err := c.Quit(); err != nil {
			cancel()
			t.Fatalf("Quit: %v", err)
		}

		cancel()
		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("Serve: %v", err)
		}
	})
}

type timeoutAcceptError struct{}

func (timeoutAcceptError) Error() string   { return "timeout accept error" }
func (timeoutAcceptError) Timeout() bool   { return true }
func (timeoutAcceptError) Temporary() bool { return false }

type flakyListener struct {
	net.Listener
	mu        sync.Mutex
	remaining int
}

func (l *flakyListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	if l.remaining > 0 {
		l.remaining--
		l.mu.Unlock()
		return nil, timeoutAcceptError{}
	}
	l.mu.Unlock()
	return l.Listener.Accept()
}

func TestLibraryClientSendRecoversTransaction(t *testing.T) {
	cases := []struct {
		name string
		send func(*smtp.Client) error
	}{
		{
			name: "Send",
			send: func(c *smtp.Client) error {
				return c.Send("a@example.com", []string{"one@example.com", "two@example.com"}, bytes.NewReader([]byte("Subject: test\r\n\r\nhello\r\n")))
			},
		},
		{
			name: "SendMessage",
			send: func(c *smtp.Client) error {
				return c.SendMessage(&smtp.Message{
					From:       "a@example.com",
					Recipients: []string{"one@example.com", "two@example.com"},
					Subject:    "test",
					Body:       []byte("hello"),
				})
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			t.Cleanup(func() {
				closeTestConn(t, serverConn)
				closeTestConn(t, clientConn)
			})

			handler := &captureHandler{}
			srv := smtp.NewServer(smtp.ServerConfig{
				Timeout:       2 * time.Second,
				MaxRecipients: 1,
				Handler:       handler,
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

			err := tc.send(c)
			requireReplyCode(t, err, 452)
			if !strings.Contains(err.Error(), "Too many recipients") {
				t.Fatalf("error = %v, want original RCPT rejection", err)
			}

			msg := &smtp.Message{
				From:       "a@example.com",
				Recipients: []string{"one@example.com"},
				Body:       []byte("hello"),
			}
			if tc.name == "Send" {
				err = c.Send("a@example.com", []string{"one@example.com"}, bytes.NewReader([]byte("Subject: test\r\n\r\nhello\r\n")))
			} else {
				err = c.SendMessage(msg)
			}

			if err != nil {
				t.Fatalf("second send after recovery: %v", err)
			}

			if got := len(handler.snapshot()); got != 1 {
				t.Fatalf("captured messages = %d, want 1", got)
			}

			if err := c.Quit(); err != nil {
				t.Fatalf("Quit: %v", err)
			}

			if err := waitRunnerDone(t, runner.done); err != nil {
				t.Fatalf("ServeConn: %v", err)
			}
		})
	}

	t.Run("local RCPT encoding error", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: &captureHandler{},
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

		err := c.Send("a@example.com", []string{"one@example.com", "bad"}, bytes.NewReader([]byte("hello\r\n")))
		if !errors.Is(err, smtp.ErrInvalidSyntax) {
			t.Fatalf("Send local RCPT error = %v, want ErrInvalidSyntax", err)
		}

		if err := c.SendMessage(&smtp.Message{
			From:       "a@example.com",
			Recipients: []string{"one@example.com"},
			Body:       []byte("hello"),
		}); err != nil {
			t.Fatalf("SendMessage after local RCPT error: %v", err)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})
}

func TestLibraryServerHandlerPanicRecovery(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	oldWriter := log.Writer()
	var logBuf bytes.Buffer
	log.SetOutput(&logBuf)
	t.Cleanup(func() {
		log.SetOutput(oldWriter)
	})

	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout: 2 * time.Second,
		Handler: smtp.HandlerFunc(func(_ context.Context, env smtp.Envelope, data io.Reader) error {
			if string(env.From) == "panic@example.com" {
				panic("boom")
			}

			_, err := io.Copy(io.Discard, data)
			return err
		}),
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

	err := c.Send("panic@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("hello\r\n")))
	requireReplyCode(t, err, 451)

	if err := c.Send("ok@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("hello\r\n"))); err != nil {
		t.Fatalf("Send after handler panic: %v", err)
	}

	if got := logBuf.String(); !strings.Contains(got, "message handler panic: boom") {
		t.Fatalf("log output = %q, want handler panic stack trace", got)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

func TestLibraryServerDataErrors(t *testing.T) {
	cases := []struct {
		name    string
		handler smtp.MessageHandler
		data    []byte
		code    int
	}{
		{
			name:    "syntax error read by handler",
			handler: &captureHandler{},
			data:    []byte("hello\r\nbad\nline\r\n.\r\n"),
			code:    500,
		},
		{
			name:    "syntax error drained without handler",
			handler: nil,
			data:    []byte("bad\nline\r\n.\r\n"),
			code:    500,
		},
		{
			name:    "line limit drained without handler",
			handler: nil,
			data:    append(append(bytes.Repeat([]byte("a"), 999), '\r', '\n'), []byte(".\r\n")...),
			code:    552,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			t.Cleanup(func() {
				closeTestConn(t, serverConn)
				closeTestConn(t, clientConn)
			})

			srv := smtp.NewServer(smtp.ServerConfig{
				Timeout: 2 * time.Second,
				Handler: tc.handler,
			})
			runner := &serveConnRunner{
				srv:  srv,
				conn: serverConn,
				done: make(chan error, 1),
			}
			go runner.run(context.Background())

			raw := newTestClient(clientConn)
			if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
				t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
			}

			ehlo := smtp.Command{Command: []byte("EHLO"), Argument: []byte("client")}
			if err := raw.sendCommandAndRead(&ehlo); err != nil || raw.reply.Code != 250 {
				t.Fatalf("EHLO: (%v, %d)", err, raw.reply.Code)
			}

			mail := smtp.Command{Command: []byte("MAIL"), Path: []byte("a@example.com")}
			if err := raw.sendCommandAndRead(&mail); err != nil || raw.reply.Code != 250 {
				t.Fatalf("MAIL: (%v, %d)", err, raw.reply.Code)
			}

			rcpt := smtp.Command{Command: []byte("RCPT"), Path: []byte("r@example.com")}
			if err := raw.sendCommandAndRead(&rcpt); err != nil || raw.reply.Code != 250 {
				t.Fatalf("RCPT: (%v, %d)", err, raw.reply.Code)
			}

			data := smtp.Command{Command: []byte("DATA")}
			if err := raw.sendCommandAndRead(&data); err != nil || raw.reply.Code != 354 {
				t.Fatalf("DATA: (%v, %d)", err, raw.reply.Code)
			}

			if err := raw.writeAll(tc.data); err != nil {
				t.Fatalf("write DATA: %v", err)
			}

			if err := raw.readReply(); err != nil {
				t.Fatalf("read DATA reply: %v", err)
			}

			if raw.reply.Code != tc.code {
				t.Fatalf("DATA error reply = %d, want %d", raw.reply.Code, tc.code)
			}

			if err := waitRunnerDone(t, runner.done); err == nil {
				t.Fatal("ServeConn returned nil after invalid DATA")
			}
		})
	}
}

func TestLibraryServerSIZEParameter(t *testing.T) {
	const maxInt64 = int64(1<<63 - 1)

	cases := []struct {
		name       string
		maxMessage int64
		advertise  bool
		mailChecks []struct {
			params []smtp.Parameter
			code   int
		}
	}{
		{
			name:       "disabled limit",
			maxMessage: -1,
			advertise:  false,
			mailChecks: []struct {
				params []smtp.Parameter
				code   int
			}{
				{params: nil, code: 250},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("10"), HasValue: true}}, code: 555},
				{params: []smtp.Parameter{{Key: []byte("SIZE")}}, code: 555},
			},
		},
		{
			name:       "validation",
			maxMessage: maxInt64,
			advertise:  true,
			mailChecks: []struct {
				params []smtp.Parameter
				code   int
			}{
				{params: nil, code: 250},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("0"), HasValue: true}}, code: 250},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("9223372036854775807"), HasValue: true}}, code: 250},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("5000000000000000000"), HasValue: true}}, code: 250},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("9223372036854775808"), HasValue: true}}, code: 552},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("99999999999999999999"), HasValue: true}}, code: 552},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("000000000000000000001"), HasValue: true}}, code: 501},
				{params: []smtp.Parameter{{Key: []byte("SIZE"), Value: []byte("12x"), HasValue: true}}, code: 501},
				{params: []smtp.Parameter{{Key: []byte("SIZE")}}, code: 501},
				{params: []smtp.Parameter{
					{Key: []byte("SIZE"), Value: []byte("10"), HasValue: true},
					{Key: []byte("SIZE"), Value: []byte("20"), HasValue: true},
				}, code: 555},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			serverConn, clientConn := net.Pipe()
			t.Cleanup(func() {
				closeTestConn(t, serverConn)
				closeTestConn(t, clientConn)
			})

			srv := smtp.NewServer(smtp.ServerConfig{
				Timeout:        2 * time.Second,
				MaxMessageSize: tc.maxMessage,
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

			hasSize := false
			for _, line := range c.LastReply().Lines {
				if strings.HasPrefix(string(line.Text), "SIZE ") {
					hasSize = true
					break
				}
			}

			if hasSize != tc.advertise {
				t.Fatalf("EHLO advertises SIZE = %v, want %v", hasSize, tc.advertise)
			}

			for _, check := range tc.mailChecks {
				err := c.MailFrom("a@example.com", check.params)
				if check.code == 250 {
					if err != nil {
						t.Fatalf("MailFrom(%v): %v", check.params, err)
					}
				} else {
					requireReplyCode(t, err, check.code)
				}

				if err := c.Rset(); err != nil {
					t.Fatalf("Rset: %v", err)
				}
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

func TestLibraryServerSyntaxErrorResync(t *testing.T) {
	run := func(t *testing.T, input []byte, chunk int) []string {
		t.Helper()

		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		srv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})
		runner := &serveConnRunner{
			srv:  srv,
			conn: serverConn,
			done: make(chan error, 1),
		}
		go runner.run(context.Background())

		raw := newTestClient(clientConn)
		if err := raw.readReply(); err != nil || raw.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, raw.reply.Code)
		}

		writeDone := make(chan error, 1)
		go raw.writeFragmented(input, chunk, writeDone)

		replies := make([]string, 0, 3)
		for range 3 {
			if err := raw.readReply(); err != nil {
				t.Fatalf("readReply: %v", err)
			}

			if len(raw.reply.Lines) == 0 {
				t.Fatalf("reply %d has no lines", raw.reply.Code)
			}

			replies = append(replies, fmt.Sprintf("%d %s", raw.reply.Code, raw.reply.Lines[0].Text))
		}

		select {
		case err := <-writeDone:
			if err != nil {
				t.Fatalf("write input: %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("writer did not finish")
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}

		return replies
	}

	inputs := []struct {
		name  string
		input []byte
	}{
		{"overlong line", []byte("NOOP " + strings.Repeat("a", 507) + "\r\nNOOP\r\nQUIT\r\n")},
		{"invalid CR", []byte("NOOP\rX\nNOOP\r\nQUIT\r\n")},
		{"bare LF", []byte("\nNOOP\r\nQUIT\r\n")},
	}

	for _, tc := range inputs {
		t.Run(tc.name, func(t *testing.T) {
			want := run(t, tc.input, len(tc.input))
			if want[0] != "500 5.5.2 Syntax error" || want[1] != "250 2.0.0 OK" || want[2] != "221 2.0.0 Bye" {
				t.Fatalf("unsplit replies = %v", want)
			}

			chunks := []int{1, 2, 3, 7, 64, 512}
			for _, chunk := range chunks {
				if chunk >= len(tc.input) {
					continue
				}

				got := run(t, tc.input, chunk)
				if !slices.Equal(got, want) {
					t.Fatalf("chunk %d replies = %v, want %v", chunk, got, want)
				}
			}
		})
	}
}

func TestLibraryClientDisableAutoRSET(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	handler := &captureHandler{}
	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout:       2 * time.Second,
		MaxRecipients: 1,
		Handler:       handler,
	})
	runner := &serveConnRunner{
		srv:  srv,
		conn: serverConn,
		done: make(chan error, 1),
	}
	go runner.run(context.Background())

	c := smtp.NewClient(clientConn, smtp.ClientConfig{
		Timeout:         2 * time.Second,
		DisableAutoRSET: true,
	})
	if err := c.ReadGreeting(); err != nil {
		t.Fatalf("ReadGreeting: %v", err)
	}

	if err := c.Ehlo("client"); err != nil {
		t.Fatalf("Ehlo: %v", err)
	}

	err := c.Send("a@example.com", []string{"one@example.com", "two@example.com"}, bytes.NewReader([]byte("hello\r\n")))
	requireReplyCode(t, err, 452)

	if err := c.Send("a@example.com", []string{"one@example.com"}, bytes.NewReader([]byte("hello\r\n"))); err == nil {
		t.Fatal("Send without RSET succeeded, want sequence error")
	} else {
		requireReplyCode(t, err, 503)
	}

	if err := c.Rset(); err != nil {
		t.Fatalf("explicit Rset: %v", err)
	}

	if err := c.Send("a@example.com", []string{"one@example.com"}, bytes.NewReader([]byte("hello\r\n"))); err != nil {
		t.Fatalf("Send after explicit Rset: %v", err)
	}

	if got := len(handler.snapshot()); got != 1 {
		t.Fatalf("captured messages = %d, want 1", got)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

type scriptedServer struct {
	conn net.Conn
	step func(*bufio.Reader, net.Conn) error
	done chan error
}

func (s *scriptedServer) run() {
	err := s.step(bufio.NewReader(s.conn), s.conn)
	if closeErr := s.conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
		if err == nil {
			err = closeErr
		}
	}

	s.done <- err
}

func readScriptLine(br *bufio.Reader, prefix string) error {
	line, err := br.ReadString('\n')
	if err != nil {
		return err
	}

	if !strings.HasPrefix(line, prefix) {
		return fmt.Errorf("scripted server got %q, want prefix %q", line, prefix)
	}

	return nil
}

func writeScriptReply(conn net.Conn, text string) error {
	_, err := io.WriteString(conn, text)
	return err
}

func TestLibraryClientTransactionErrorRecoveryPaths(t *testing.T) {
	t.Run("DATA rejected before 354", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if _, err := io.WriteString(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT ", "DATA"} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "DATA":
						if err := writeScriptReply(conn, "451 4.3.0 try later\r\n"); err != nil {
							return err
						}
					default:
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					}
				}

				if err := readScriptLine(br, "RSET"); err != nil {
					return err
				}

				if _, err := io.WriteString(conn, "250 2.0.0 reset\r\n"); err != nil {
					return err
				}

				if err := readScriptLine(br, "QUIT"); err != nil {
					return err
				}

				_, err := io.WriteString(conn, "221 2.0.0 bye\r\n")
				return err
			},
		}
		go server.run()

		c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
		if err := c.ReadGreeting(); err != nil {
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		err := c.Send("a@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("hello\r\n")))
		requireReplyCode(t, err, 451)
		if !strings.Contains(err.Error(), "try later") {
			t.Fatalf("Send error = %v, want original DATA rejection", err)
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit after DATA rejection recovery: %v", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})

	t.Run("RSET failure closes client", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if _, err := io.WriteString(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT "} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "MAIL ":
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					case "RCPT ":
						if err := writeScriptReply(conn, "452 4.5.3 too many\r\n"); err != nil {
							return err
						}
					}
				}

				if err := readScriptLine(br, "RSET"); err != nil {
					return err
				}

				if _, err := io.WriteString(conn, "500 5.5.1 rset broken\r\n"); err != nil {
					return err
				}

				_, err := br.ReadByte()
				if err == nil {
					return errors.New("client sent data after failed RSET")
				}

				return nil
			},
		}
		go server.run()

		c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
		if err := c.ReadGreeting(); err != nil {
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		err := c.Send("a@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("hello\r\n")))
		requireReplyCode(t, err, 452)
		if !strings.Contains(err.Error(), "too many") {
			t.Fatalf("Send error = %v, want original RCPT rejection", err)
		}

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after failed RSET = %v, want ErrInvalidArgument", err)
		}

		if err := c.Close(); err != nil {
			t.Fatalf("Close after failed RSET: %v", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})

	t.Run("421 closes without RSET", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if _, err := io.WriteString(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT "} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "MAIL ":
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					case "RCPT ":
						if err := writeScriptReply(conn, "421 4.4.2 closing\r\n"); err != nil {
							return err
						}
					}
				}

				_, err := br.ReadByte()
				if err == nil {
					return errors.New("client sent data after 421")
				}

				return nil
			},
		}
		go server.run()

		c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
		if err := c.ReadGreeting(); err != nil {
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		err := c.Send("a@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("hello\r\n")))
		requireReplyCode(t, err, 421)

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after 421 = %v, want ErrInvalidArgument", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})

	t.Run("transport EOF closes without RSET", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if err := writeScriptReply(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT "} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "MAIL ":
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					}
				}

				return nil
			},
		}
		go server.run()

		c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
		if err := c.ReadGreeting(); err != nil {
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		err := c.Send("a@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("hello\r\n")))
		if !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrClosedPipe) {
			t.Fatalf("Send transport error = %v, want io.EOF or io.ErrClosedPipe", err)
		}

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after transport EOF = %v, want ErrInvalidArgument", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})

	t.Run("malformed reply closes without RSET", func(t *testing.T) {
		serverConn, clientConn := net.Pipe()
		t.Cleanup(func() {
			closeTestConn(t, serverConn)
			closeTestConn(t, clientConn)
		})

		server := &scriptedServer{
			conn: serverConn,
			done: make(chan error, 1),
			step: func(br *bufio.Reader, conn net.Conn) error {
				if _, err := io.WriteString(conn, "220 test\r\n"); err != nil {
					return err
				}

				for _, prefix := range []string{"EHLO ", "MAIL ", "RCPT "} {
					if err := readScriptLine(br, prefix); err != nil {
						return err
					}

					switch prefix {
					case "EHLO ":
						if err := writeScriptReply(conn, "250 test\r\n"); err != nil {
							return err
						}
					case "MAIL ":
						if err := writeScriptReply(conn, "250 2.0.0 OK\r\n"); err != nil {
							return err
						}
					case "RCPT ":
						if err := writeScriptReply(conn, "bogus\r\n"); err != nil {
							return err
						}
					}
				}

				_, err := br.ReadByte()
				if err == nil {
					return errors.New("client sent data after malformed reply")
				}

				return nil
			},
		}
		go server.run()

		c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
		if err := c.ReadGreeting(); err != nil {
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := c.Ehlo("client"); err != nil {
			t.Fatalf("Ehlo: %v", err)
		}

		err := c.Send("a@example.com", []string{"r@example.com"}, bytes.NewReader([]byte("hello\r\n")))
		if !errors.Is(err, smtp.ErrInvalidSyntax) {
			t.Fatalf("Send malformed reply error = %v, want ErrInvalidSyntax", err)
		}

		if err := c.Noop(); !errors.Is(err, smtp.ErrInvalidArgument) {
			t.Fatalf("Noop after malformed reply = %v, want ErrInvalidArgument", err)
		}

		if err := waitRunnerDone(t, server.done); err != nil {
			t.Fatalf("scripted server: %v", err)
		}
	})
}

type trackingListener struct {
	net.Listener
	closeOnce sync.Once
	closed    chan struct{}
}

func newTrackingListener(t *testing.T, addr string) *trackingListener {
	t.Helper()

	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}

	return &trackingListener{Listener: ln, closed: make(chan struct{})}
}

func (l *trackingListener) Close() error {
	err := l.Listener.Close()
	l.closeOnce.Do(func() { close(l.closed) })
	return err
}

type gatedFailListener struct {
	net.Listener
	mu       sync.Mutex
	accepted bool
	failGate <-chan struct{}
}

func (l *gatedFailListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	first := !l.accepted
	if first {
		l.accepted = true
	}
	l.mu.Unlock()

	if first {
		return l.Listener.Accept()
	}

	<-l.failGate
	return nil, errors.New("accept failed permanently")
}

func TestLibraryServerPostmasterRecipient(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	handler := &captureHandler{}
	srv := smtp.NewServer(smtp.ServerConfig{
		Timeout: 2 * time.Second,
		Handler: handler,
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

	if err := c.RcptTo("Postmaster", nil); err != nil {
		t.Fatalf("RcptTo Postmaster: %v", err)
	}

	if err := c.Data(bytes.NewReader([]byte("hello\r\n"))); err != nil {
		t.Fatalf("Data: %v", err)
	}

	messages := handler.snapshot()
	if len(messages) != 1 || len(messages[0].Recipients) != 1 || messages[0].Recipients[0] != "Postmaster" {
		t.Fatalf("captured messages = %+v", messages)
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

func TestLibraryClientBareReply(t *testing.T) {
	serverConn, clientConn := net.Pipe()
	t.Cleanup(func() {
		closeTestConn(t, serverConn)
		closeTestConn(t, clientConn)
	})

	server := &scriptedServer{
		conn: serverConn,
		done: make(chan error, 1),
		step: func(br *bufio.Reader, conn net.Conn) error {
			if err := writeScriptReply(conn, "220\r\n"); err != nil {
				return err
			}

			if err := readScriptLine(br, "EHLO "); err != nil {
				return err
			}

			if err := writeScriptReply(conn, "250\r\n"); err != nil {
				return err
			}

			if err := readScriptLine(br, "QUIT"); err != nil {
				return err
			}

			return writeScriptReply(conn, "221\r\n")
		},
	}
	go server.run()

	c := smtp.NewClient(clientConn, smtp.ClientConfig{Timeout: 2 * time.Second})
	if err := c.ReadGreeting(); err != nil {
		t.Fatalf("ReadGreeting bare reply: %v", err)
	}

	if c.LastReply().Code != 220 {
		t.Fatalf("greeting code = %d", c.LastReply().Code)
	}

	if err := c.Ehlo("client"); err != nil {
		t.Fatalf("Ehlo bare reply: %v", err)
	}

	if c.LastReply().Code != 250 || len(c.LastReply().Lines) != 1 || len(c.LastReply().Lines[0].Text) != 0 {
		t.Fatalf("EHLO bare reply = %+v", c.LastReply())
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit bare reply: %v", err)
	}

	if err := waitRunnerDone(t, server.done); err != nil {
		t.Fatalf("scripted server: %v", err)
	}
}

func TestLibraryServerLifecycle(t *testing.T) {
	t.Run("restart closes listener and works again", func(t *testing.T) {
		srv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})

		for i := range 3 {
			ln := newTrackingListener(t, "127.0.0.1:0")
			ctx, cancel := context.WithCancel(context.Background())
			runner := &serveRunner{srv: srv, ln: ln, done: make(chan error, 1)}
			go runner.run(ctx)

			dialer := net.Dialer{Timeout: time.Second}
			conn, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
			if err != nil {
				cancel()
				t.Fatalf("iteration %d Dial: %v", i, err)
			}

			c := smtp.NewClient(conn, smtp.ClientConfig{Timeout: time.Second})
			if err := c.ReadGreeting(); err != nil {
				cancel()
				t.Fatalf("iteration %d ReadGreeting: %v", i, err)
			}

			if err := c.Quit(); err != nil {
				cancel()
				t.Fatalf("iteration %d Quit: %v", i, err)
			}

			closeTestConn(t, conn)
			cancel()

			if err := waitRunnerDone(t, runner.done); err != nil {
				t.Fatalf("iteration %d Serve: %v", i, err)
			}

			select {
			case <-ln.closed:
			default:
				t.Fatalf("iteration %d listener not closed before Serve returned", i)
			}
		}
	})

	t.Run("accept error cancels handler context", func(t *testing.T) {
		base := newTrackingListener(t, "127.0.0.1:0")
		t.Cleanup(func() {
			closeTestListener(t, base)
		})

		handlerStarted := make(chan struct{})
		handlerDone := make(chan struct{})
		var handlerCtx context.Context

		srv := smtp.NewServer(smtp.ServerConfig{
			Timeout: 2 * time.Second,
			Handler: smtp.HandlerFunc(func(ctx context.Context, _ smtp.Envelope, data io.Reader) error {
				if _, err := io.Copy(io.Discard, data); err != nil {
					return err
				}

				handlerCtx = ctx
				close(handlerStarted)
				<-ctx.Done()
				close(handlerDone)
				return nil
			}),
		})

		gated := &gatedFailListener{Listener: base, failGate: handlerStarted}
		runner := &serveRunner{srv: srv, ln: gated, done: make(chan error, 1)}
		go runner.run(context.Background())

		clientDone := make(chan error, 1)
		go func() {
			dialer := net.Dialer{Timeout: time.Second}
			conn, err := dialer.DialContext(context.Background(), "tcp", base.Addr().String())
			if err != nil {
				clientDone <- err
				return
			}

			c := smtp.NewClient(conn, smtp.ClientConfig{Timeout: time.Second})
			err = c.ReadGreeting()
			if err == nil {
				err = c.Ehlo("client")
			}

			if err == nil {
				err = c.SendMessage(&smtp.Message{
					From:       "a@example.com",
					Recipients: []string{"r@example.com"},
					Body:       []byte("hello"),
				})
			}

			if closeErr := c.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				t.Logf("client close: %v", closeErr)
			}

			clientDone <- err
		}()

		if err := waitRunnerDone(t, runner.done); err == nil {
			t.Fatal("Serve returned nil after permanent Accept error")
		}

		select {
		case <-handlerDone:
		case <-time.After(2 * time.Second):
			t.Fatal("handler did not observe context cancellation")
		}

		if handlerCtx == nil || handlerCtx.Err() == nil {
			t.Fatal("handler context was not canceled")
		}

		select {
		case clientErr := <-clientDone:
			if clientErr == nil {
				t.Log("client finished cleanly after server stop")
			}
		case <-time.After(2 * time.Second):
			t.Fatal("client goroutine did not finish")
		}
	})

	t.Run("ListenAndServe rejects when already serving", func(t *testing.T) {
		ln := newTrackingListener(t, "127.0.0.1:0")
		srv := smtp.NewServer(smtp.ServerConfig{Timeout: 2 * time.Second})
		ctx, cancel := context.WithCancel(context.Background())
		runner := &serveRunner{srv: srv, ln: ln, done: make(chan error, 1)}
		go runner.run(ctx)

		dialer := net.Dialer{Timeout: time.Second}
		conn, err := dialer.DialContext(ctx, "tcp", ln.Addr().String())
		if err != nil {
			cancel()
			t.Fatalf("Dial: %v", err)
		}

		c := smtp.NewClient(conn, smtp.ClientConfig{Timeout: time.Second})
		if err := c.ReadGreeting(); err != nil {
			cancel()
			closeTestConn(t, conn)
			t.Fatalf("ReadGreeting: %v", err)
		}

		if err := srv.ListenAndServe(context.Background(), "127.0.0.1:0"); err == nil {
			cancel()
			closeTestConn(t, conn)
			t.Fatal("ListenAndServe while serving returned nil")
		}

		closeTestConn(t, conn)
		cancel()
		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("Serve: %v", err)
		}
	})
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

	if err := c.Close(); err != nil {
		t.Fatalf("second Close nil conn err = %v", err)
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
