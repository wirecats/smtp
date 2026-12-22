package smtp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log"
	"net"
	"strconv"
	"sync"
	"time"
)

const (
	defaultServerTimeout  = 2 * time.Minute
	defaultMaxMessageSize = int64(1 << 20)
	defaultMaxRecipients  = 100
)

var (
	errServerServing = errors.New("smtp: server is already serving")
	errInvalidData   = errors.New("smtp: invalid DATA stream")
)

// Envelope is the SMTP envelope passed to a MessageHandler. From is the
// reverse-path mailbox (empty for the null path), and Recipients contains the
// forward-path mailboxes. Slices are owned by the server session and remain
// valid only for the duration of HandleMessage; a handler that retains them
// must copy the bytes.
type Envelope struct {
	From       []byte
	Recipients [][]byte
}

// MessageHandler consumes one accepted DATA transaction. The data reader streams the
// dot-unstuffed message bytes until EOF; the handler should read until EOF for
// streaming behavior, or may return early and let the server drain and reject
// or accept according to the returned error.
//
// Returning nil accepts the message with a 250 reply. Returning a *ReplyError
// with a 4xx or 5xx code rejects it with that reply. Returning any other error
// rejects it with a temporary 451 reply. If the message exceeds
// ServerConfig.MaxMessageSize, reads from data return ErrMessageTooLarge and
// the server replies with 552.
type MessageHandler interface {
	// HandleMessage processes one accepted message transaction.
	HandleMessage(ctx context.Context, env Envelope, data io.Reader) error
}

// HandlerFunc adapts a function to MessageHandler. A nil HandlerFunc accepts
// messages only if data is consumed by the server's drain path.
type HandlerFunc func(ctx context.Context, env Envelope, data io.Reader) error

// ServerConfig configures a Server. The zero value listens with hostname
// "localhost", a 2-minute per-operation deadline, a 1 MiB message limit, and
// up to 100 recipients per transaction.
type ServerConfig struct {
	// Hostname is used in the greeting and EHLO/HELO replies. Defaults to
	// "localhost". Values that are empty, longer than 255 octets, or not a
	// valid domain/address-literal also fall back to "localhost".
	Hostname string

	// Timeout is applied as a network deadline before each read and write.
	// Values <= 0 use the default 2 minutes.
	Timeout time.Duration

	// MaxMessageSize is the maximum DATA message size in octets. Zero uses the
	// default 1 MiB; a negative value disables the SIZE limit and SIZE
	// advertisement.
	MaxMessageSize int64

	// MaxRecipients is the maximum recipients per transaction. Values <= 0 use
	// the default 100.
	MaxRecipients int

	// Handler consumes accepted message data. A nil handler accepts and
	// discards messages after fully consuming DATA.
	Handler MessageHandler
}

// Server is a lightweight SMTP server session library. It performs protocol
// framing, sequencing, limits, deadlines, pipelining, and streaming DATA
// decoding, and delegates message acceptance to an optional MessageHandler. It
// never relays or delivers mail itself.
//
// Serve may be called once at a time; ServeConn may be called concurrently for
// independent connections. Configuration is read-only after NewServer.
type Server struct {
	cfg      ServerConfig
	greeting string
	heloText string
	capLines []ReplyLine

	mu       sync.Mutex
	serving  bool
	closing  bool
	listener net.Listener
	conns    map[net.Conn]struct{}
	wg       sync.WaitGroup
}

type serverSession struct {
	srv  *Server
	conn net.Conn

	cmd    Command
	params [16]Parameter
	reply  Reply

	enc      Encoder
	dec      Decoder
	dataOut  [8192]byte
	dataDone bool
	dataErr  error

	in      []byte
	readBuf [4096]byte
	readErr error
	out     [2048]byte

	greeted  bool
	haveMail bool
	from     []byte

	recipientStore [][]byte
	recipients     int

	messageSize int64
	tooBig      bool
}

type dataReader struct {
	session *serverSession
	pending []byte
	offset  int
	done    bool
}

// NewServer returns a Server using the optional configuration. At most one
// configuration is used; omitted or zero fields use defaults.
func NewServer(cfg ...ServerConfig) *Server {
	var c ServerConfig
	if len(cfg) > 0 {
		c = cfg[0]
	}

	if c.Hostname == "" {
		c.Hostname = "localhost"
	}

	if err := NewEncoder().ValidateDomain(c.Hostname); err != nil {
		c.Hostname = "localhost"
	}

	if c.Timeout <= 0 {
		c.Timeout = defaultServerTimeout
	}

	if c.MaxMessageSize == 0 {
		c.MaxMessageSize = defaultMaxMessageSize
	}

	if c.MaxRecipients <= 0 {
		c.MaxRecipients = defaultMaxRecipients
	}

	lines := make([]ReplyLine, 0, 4)
	lines = append(lines, ReplyLine{Text: []byte(c.Hostname)})
	if c.MaxMessageSize >= 0 {
		lines = append(lines, ReplyLine{Text: []byte("SIZE " + strconv.FormatInt(c.MaxMessageSize, 10))})
	}

	lines = append(lines,
		ReplyLine{Text: []byte("PIPELINING")},
		ReplyLine{Text: []byte("HELP")},
	)

	return &Server{
		cfg:      c,
		greeting: c.Hostname + " ESMTP ready",
		heloText: c.Hostname,
		capLines: lines,
		conns:    make(map[net.Conn]struct{}),
	}
}

func (s *serverSession) writeAll(data []byte) error {
	if err := s.conn.SetWriteDeadline(time.Now().Add(s.srv.cfg.Timeout)); err != nil {
		return err
	}

	for len(data) > 0 {
		n, err := s.conn.Write(data)
		if err != nil {
			return err
		}

		if n == 0 {
			return io.ErrShortWrite
		}

		data = data[n:]
	}

	return nil
}

func (s *serverSession) sendSimple(code int, text string) error {
	s.reply = Reply{}
	s.reply.Code = code
	s.reply.Text = []byte(text)
	n, err := s.enc.EncodeReply(s.out[:], &s.reply)
	if err != nil {
		return err
	}

	return s.writeAll(s.out[:n])
}

func (s *serverSession) sendCapabilities() error {
	s.reply = Reply{}
	s.reply.Code = 250
	s.reply.Lines = s.srv.capLines
	n, err := s.enc.EncodeReply(s.out[:], &s.reply)
	if err != nil {
		return err
	}

	return s.writeAll(s.out[:n])
}

func (s *serverSession) readMore() error {
	if s.readErr != nil {
		return s.readErr
	}

	if err := s.conn.SetReadDeadline(time.Now().Add(s.srv.cfg.Timeout)); err != nil {
		return err
	}

	n, err := s.conn.Read(s.readBuf[:])
	if n > 0 {
		s.in = append(s.in, s.readBuf[:n]...)
	}

	if err != nil {
		if n > 0 {
			s.readErr = err
			return nil
		}

		return err
	}

	return nil
}

func (s *serverSession) resetTransaction() {
	s.haveMail = false
	s.recipients = 0
	s.messageSize = 0
	s.tooBig = false
	s.dataDone = false
	s.dataErr = nil
}

func (*serverSession) keyEqual(b []byte, upper string) bool {
	if len(b) != len(upper) {
		return false
	}

	for i := range b {
		x := b[i]
		if x >= 'a' && x <= 'z' {
			x -= 'a' - 'A'
		}

		if x != upper[i] {
			return false
		}
	}

	return true
}

func (s *serverSession) validateMailParams() (code int, text string) {
	seenSize := false

	for i := range s.cmd.Params {
		p := &s.cmd.Params[i]
		if !s.keyEqual(p.Key, "SIZE") || seenSize {
			return 555, "5.5.4 Unsupported MAIL parameter"
		}

		seenSize = true
		if !p.HasValue || len(p.Value) == 0 {
			return 501, "5.5.4 SIZE requires a numeric value"
		}

		var size int64
		for _, x := range p.Value {
			if x < '0' || x > '9' {
				return 501, "5.5.4 SIZE requires a numeric value"
			}

			if size > (1<<62)/10 {
				return 552, "5.3.4 Message size exceeds fixed maximum message size"
			}

			size = size*10 + int64(x-'0')
		}

		if s.srv.cfg.MaxMessageSize >= 0 && size > s.srv.cfg.MaxMessageSize {
			return 552, "5.3.4 Message size exceeds fixed maximum message size"
		}
	}

	return 0, ""
}

func (s *serverSession) accountMessageBytes(written int) {
	if written == 0 || s.tooBig {
		return
	}

	limit := s.srv.cfg.MaxMessageSize
	if limit >= 0 && int64(written) > limit-s.messageSize {
		s.tooBig = true
		return
	}

	s.messageSize += int64(written)
}

func (r *dataReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	for r.offset >= len(r.pending) {
		if r.session.tooBig {
			return 0, ErrMessageTooLarge
		}

		if r.done {
			return 0, io.EOF
		}

		if len(r.session.in) == 0 {
			if err := r.session.readMore(); err != nil {
				r.session.dataErr = err
				return 0, err
			}
		}

		consumed, written, done, err := r.session.dec.DecodeData(r.session.dataOut[:], r.session.in)
		r.session.in = r.session.in[consumed:]
		if errors.Is(err, ErrBufferTooSmall) {
			if consumed == 0 && written == 0 {
				r.session.dataErr = err
				return 0, err
			}

			if written == 0 {
				continue
			}
		} else if err != nil {
			r.session.dataErr = err
			r.done = true
			return 0, err
		}

		r.session.accountMessageBytes(written)
		if done {
			r.done = true
			r.session.dataDone = true
		}

		if r.session.tooBig {
			r.pending = nil
			r.offset = 0
			return 0, ErrMessageTooLarge
		}

		r.pending = r.session.dataOut[:written]
		r.offset = 0
	}

	n := copy(p, r.pending[r.offset:])
	r.offset += n
	return n, nil
}

func (s *serverSession) drainData() error {
	for {
		if s.dataDone {
			return nil
		}

		if len(s.in) == 0 {
			if err := s.readMore(); err != nil {
				return err
			}
		}

		for len(s.in) > 0 {
			consumed, written, done, err := s.dec.DecodeData(s.dataOut[:], s.in)
			s.in = s.in[consumed:]
			s.accountMessageBytes(written)
			if errors.Is(err, ErrBufferTooSmall) {
				if consumed == 0 && written == 0 {
					return err
				}

				continue
			}

			if err != nil {
				return err
			}

			if done {
				s.dataDone = true
				return nil
			}
		}
	}
}

func (s *serverSession) sendHandlerError(handlerErr error) error {
	if replyErr, ok := errors.AsType[*ReplyError](handlerErr); ok &&
		(replyErr.Code/100 == 4 || replyErr.Code/100 == 5) {
		s.reply = Reply{}
		s.reply.Code = replyErr.Code
		s.reply.Text = []byte(replyErr.Text)
		if n, err := s.enc.EncodeReply(s.out[:], &s.reply); err == nil {
			return s.writeAll(s.out[:n])
		}
	}

	return s.sendSimple(451, "4.3.0 Temporary handler failure")
}

func (s *serverSession) processData(ctx context.Context) error {
	s.dec.Reset()
	s.dataDone = false
	s.dataErr = nil
	s.messageSize = 0
	s.tooBig = false

	if err := s.sendSimple(354, "Start mail input; end with <CRLF>.<CRLF>"); err != nil {
		return err
	}

	reader := dataReader{session: s}
	var handlerErr error
	if s.srv.cfg.Handler != nil {
		env := Envelope{
			From:       s.from,
			Recipients: s.recipientStore[:s.recipients],
		}
		handlerErr = s.srv.cfg.Handler.HandleMessage(ctx, env, &reader)
	}

	var drainErr error
	if s.dataErr == nil && !s.dataDone {
		drainErr = s.drainData()
		if drainErr != nil {
			s.dataErr = drainErr
		}
	}

	if s.dataErr != nil {
		s.resetTransaction()
		if errors.Is(s.dataErr, ErrInvalidSyntax) || errors.Is(s.dataErr, ErrLimitExceeded) {
			if err := s.sendSimple(550, "5.5.0 Invalid DATA"); err != nil {
				return err
			}

			return errInvalidData
		}

		return s.dataErr
	}

	tooBig := s.tooBig
	s.resetTransaction()

	if tooBig || errors.Is(handlerErr, ErrMessageTooLarge) {
		return s.sendSimple(552, "5.3.4 Message size exceeds fixed maximum message size")
	}

	if handlerErr != nil {
		return s.sendHandlerError(handlerErr)
	}

	return s.sendSimple(250, "2.0.0 Message accepted")
}

func (s *serverSession) handleCommand(ctx context.Context) (bool, error) {
	cmd := s.cmd.Command
	switch {
	case s.enc.commandIs(cmd, EHLO[:]):
		s.greeted = true
		s.resetTransaction()
		return false, s.sendCapabilities()

	case s.enc.commandIs(cmd, HELO[:]):
		s.greeted = true
		s.resetTransaction()
		return false, s.sendSimple(250, s.srv.heloText)

	case s.enc.commandIs(cmd, MAIL[:]):
		if !s.greeted || s.haveMail {
			return false, s.sendSimple(503, "5.5.1 Bad sequence of commands")
		}

		if code, text := s.validateMailParams(); code != 0 {
			return false, s.sendSimple(code, text)
		}

		s.haveMail = true
		s.recipients = 0
		s.from = append(s.from[:0], s.cmd.Path...)
		return false, s.sendSimple(250, "2.1.0 Sender OK")

	case s.enc.commandIs(cmd, RCPT[:]):
		if !s.haveMail {
			return false, s.sendSimple(503, "5.5.1 Need MAIL command first")
		}

		if len(s.cmd.Params) > 0 {
			return false, s.sendSimple(555, "5.5.4 Unsupported RCPT parameter")
		}

		if s.recipients >= s.srv.cfg.MaxRecipients {
			return false, s.sendSimple(452, "4.5.3 Too many recipients")
		}

		if s.recipients < len(s.recipientStore) {
			s.recipientStore[s.recipients] = append(s.recipientStore[s.recipients][:0], s.cmd.Path...)
		} else {
			s.recipientStore = append(s.recipientStore, append([]byte(nil), s.cmd.Path...))
		}

		s.recipients++
		return false, s.sendSimple(250, "2.1.5 Recipient OK")

	case s.enc.commandIs(cmd, DATA[:]):
		if !s.haveMail || s.recipients == 0 {
			return false, s.sendSimple(503, "5.5.1 Need RCPT command first")
		}

		return false, s.processData(ctx)

	case s.enc.commandIs(cmd, RSET[:]):
		s.resetTransaction()
		return false, s.sendSimple(250, "2.0.0 Reset")

	case s.enc.commandIs(cmd, NOOP[:]):
		return false, s.sendSimple(250, "2.0.0 OK")

	case s.enc.commandIs(cmd, VRFY[:]):
		return false, s.sendSimple(252, "2.0.0 Cannot VRFY user, but will accept message")

	case s.enc.commandIs(cmd, EXPN[:]):
		return false, s.sendSimple(502, "5.5.1 EXPN not implemented")

	case s.enc.commandIs(cmd, HELP[:]):
		return false, s.sendSimple(214, "2.0.0 Commands: EHLO HELO MAIL RCPT DATA RSET NOOP VRFY EXPN HELP QUIT")

	case s.enc.commandIs(cmd, QUIT[:]):
		return true, s.sendSimple(221, "2.0.0 Bye")

	default:
		return false, s.sendSimple(502, "5.5.1 Command not implemented")
	}
}

func (s *serverSession) serve(ctx context.Context) error {
	if err := s.sendSimple(220, s.srv.greeting); err != nil {
		return err
	}

	for {
		if len(s.in) == 0 {
			if err := s.readMore(); err != nil {
				return err
			}

			continue
		}

		consumed, err := s.dec.DecodeCommand(s.in, &s.cmd, s.params[:])
		if errors.Is(err, ErrIncomplete) {
			err = s.readMore()
			if err != nil {
				return err
			}

			continue
		}

		if err != nil {
			if wErr := s.sendSimple(500, "5.5.2 Syntax error"); wErr != nil {
				return wErr
			}

			idx := bytes.IndexByte(s.in, '\n')
			if idx < 0 {
				s.in = nil
			} else {
				s.in = s.in[idx+1:]
			}

			continue
		}

		s.in = s.in[consumed:]

		var quit bool
		quit, err = s.handleCommand(ctx)
		if err != nil {
			return err
		}

		if quit {
			return nil
		}
	}
}

func (s *Server) finishConn(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()

	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("smtp: close %s: %v", conn.RemoteAddr(), err)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer s.wg.Done()
	defer s.finishConn(conn)

	sess := &serverSession{
		srv:  s,
		conn: conn,
	}
	if err := sess.serve(ctx); err != nil &&
		!errors.Is(err, io.EOF) &&
		!errors.Is(err, net.ErrClosed) {
		log.Printf("smtp: session %s: %v", conn.RemoteAddr(), err)
	}
}

func (s *Server) shutdown() {
	s.mu.Lock()
	s.closing = true
	ln := s.listener
	conns := make([]net.Conn, 0, len(s.conns))
	for conn := range s.conns {
		conns = append(conns, conn)
	}
	s.mu.Unlock()

	if ln != nil {
		if err := ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("smtp: close listener: %v", err)
		}
	}

	for _, conn := range conns {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("smtp: close %s: %v", conn.RemoteAddr(), err)
		}
	}
}

func (s *Server) watchContext(ctx context.Context, stop <-chan struct{}) {
	select {
	case <-ctx.Done():
		s.shutdown()
	case <-stop:
	}
}

func (s *Server) acceptLoop(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return err
		}

		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			if cErr := conn.Close(); cErr != nil && !errors.Is(cErr, net.ErrClosed) {
				log.Printf("smtp: close %s: %v", conn.RemoteAddr(), cErr)
			}

			return net.ErrClosed
		}

		s.conns[conn] = struct{}{}
		s.mu.Unlock()

		s.wg.Add(1)
		go s.handleConn(ctx, conn)
	}
}

// HandleMessage calls f.
func (f HandlerFunc) HandleMessage(ctx context.Context, env Envelope, data io.Reader) error {
	if f == nil {
		return nil
	}

	return f(ctx, env, data)
}

// Serve accepts SMTP connections on ln until ctx is canceled or Accept fails.
// Canceling ctx closes ln and all active connections, waits for handlers to
// finish, and returns nil. Serve closes ln before returning.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ctx == nil || ln == nil {
		return ErrInvalidArgument
	}

	s.mu.Lock()
	if s.serving {
		s.mu.Unlock()
		return errServerServing
	}

	s.serving = true
	s.closing = false
	s.listener = ln
	s.mu.Unlock()

	stop := make(chan struct{})
	go s.watchContext(ctx, stop)

	err := s.acceptLoop(ctx, ln)
	close(stop)
	s.shutdown()
	s.wg.Wait()

	s.mu.Lock()
	s.listener = nil
	s.serving = false
	s.closing = false
	s.mu.Unlock()

	if ctx.Err() != nil && (err == nil || errors.Is(err, net.ErrClosed)) {
		return nil
	}

	return err
}

// ListenAndServe listens on addr and calls Serve. It is equivalent to creating
// the listener with net.Listen("tcp", addr) followed by Serve.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}

	return s.Serve(ctx, ln)
}

// ServeConn runs one SMTP session over conn, closes conn when the session
// ends, and returns any network, syntax, or handler error. Conn must be a
// reliable byte stream such as TCP, TLS, a Unix stream socket, or net.Pipe;
// datagram transports such as UDP are unsupported. It uses ctx as the
// context passed to MessageHandler and does not force-close conn on context
// cancellation; use the configured Timeout or close conn from the caller.
func (s *Server) ServeConn(ctx context.Context, conn net.Conn) error {
	if ctx == nil || conn == nil {
		return ErrInvalidArgument
	}

	defer s.finishConn(conn)

	sess := &serverSession{
		srv:  s,
		conn: conn,
	}
	return sess.serve(ctx)
}
