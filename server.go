package smtp

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"net"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultServerTimeout  = 2 * time.Minute
	defaultMaxMessageSize = int64(1 << 20)
	defaultMaxRecipients  = 100
)

var (
	errServerServing  = errors.New("smtp: server is already serving")
	errInvalidData    = errors.New("smtp: invalid DATA stream")
	errHandlerPanic   = errors.New("smtp: message handler panicked")
	errAuthFailed     = errors.New("smtp: authentication failed")
	errSessionTimeout = errors.New("smtp: session timeout")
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
// or accept according to the returned error. If the transport closes before the
// DATA terminator, Read returns io.ErrUnexpectedEOF instead of io.EOF; handlers
// must commit a message only after reading completes without error.
//
// Returning nil accepts the message with a 250 reply. Returning a *ReplyError
// with a 4xx or 5xx code and valid reply text rejects it with that reply.
// Invalid ReplyError values (nil, non-4xx/5xx codes, or text rejected by reply
// validation) are logged and replaced with a 451 reply. Returning any other
// error rejects it with a temporary 451 reply. A panic in HandleMessage is recovered,
// logged with a stack trace, and rejected with 451 after DATA is drained; the
// session remains usable. If the message exceeds ServerConfig.MaxMessageSize,
// reads from data return ErrMessageTooLarge and the server replies with 552.
type MessageHandler interface {
	// HandleMessage processes one accepted message transaction.
	HandleMessage(ctx context.Context, env Envelope, data io.Reader) error
}

// HandlerFunc adapts a function to MessageHandler. A nil HandlerFunc accepts
// messages only if data is consumed by the server's drain path.
type HandlerFunc func(ctx context.Context, env Envelope, data io.Reader) error

// Authenticator checks SASL credentials during the AUTH command. A nil error
// accepts the credentials; any other error rejects them with 535.
type Authenticator interface {
	// Authenticate validates the supplied mechanism and credentials. Returning
	// nil accepts the AUTH; any other error rejects it with 535.
	Authenticate(ctx context.Context, mechanism, username, password string) error
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(ctx context.Context, mechanism, username, password string) error

// Authenticate calls f. A nil AuthenticatorFunc rejects all credentials.
func (f AuthenticatorFunc) Authenticate(ctx context.Context, mechanism, username, password string) error {
	if f == nil {
		return errAuthFailed
	}

	return f(ctx, mechanism, username, password)
}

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

	// SessionTimeout, when > 0, bounds the total lifetime of a connection.
	// When expired the server attempts to send a 421 reply and closes the
	// session. Zero disables the total session deadline.
	SessionTimeout time.Duration

	// TransactionTimeout, when > 0, bounds a single MAIL transaction from MAIL
	// acceptance until its final completion or reset. Zero disables it.
	TransactionTimeout time.Duration

	// DataTimeout, when > 0, bounds the DATA/BDAT data phase from the start of
	// content transfer until its final completion (including draining). Zero
	// disables it.
	DataTimeout time.Duration

	// DrainTimeout, when > 0, bounds the time spent draining DATA/BDAT after
	// MaxMessageSize has been exceeded. Zero disables it.
	DrainTimeout time.Duration

	// MaxConnections, when > 0, limits concurrent connections accepted by Serve.
	// Excess connections receive a 421 reply and are closed.
	MaxConnections int

	// MaxMessageSize is the maximum DATA message size in octets. Zero uses the
	// default 1 MiB; a negative value disables the SIZE limit and SIZE
	// advertisement.
	MaxMessageSize int64

	// MaxRecipients is the maximum recipients per transaction. Values <= 0 use
	// the default 100.
	MaxRecipients int

	// TLSConfig enables STARTTLS when non-nil. The server advertises STARTTLS
	// only before the TLS handshake has completed. The config is cloned by
	// NewServer.
	TLSConfig *tls.Config

	// Authenticator enables AUTH PLAIN and AUTH LOGIN when non-nil. AUTH is
	// advertised in EHLO only when this is set.
	Authenticator Authenticator

	// RequireAuth rejects MAIL with 530 until AUTH succeeds.
	RequireAuth bool

	// Disable8BITMIME disables the 8BITMIME extension and BODY MAIL parameter.
	Disable8BITMIME bool

	// DisableSMTPUTF8 disables the SMTPUTF8 extension and SMTPUTF8 MAIL
	// parameter; non-ASCII envelope addresses are rejected.
	DisableSMTPUTF8 bool

	// DisableDSN disables the DSN extension and RET/ENVID/NOTIFY/ORCPT
	// parameters.
	DisableDSN bool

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
	cfg         ServerConfig
	greeting    string
	heloText    string
	capLines    []ReplyLine
	tlsCapLines []ReplyLine

	mu  sync.Mutex
	run *serverRun
}

type serverRun struct {
	srv    *Server
	ln     net.Listener
	cancel context.CancelFunc

	mu      sync.Mutex
	closing bool
	conns   map[net.Conn]struct{}
	wg      sync.WaitGroup
}

type serverSession struct {
	srv  *Server
	conn net.Conn

	cmd    CommandLine
	params [16]Parameter

	enc        Encoder
	dec        Decoder
	discardBuf [4096]byte
	dataDone   bool
	dataErr    error

	in          []byte
	inStart     int
	inEnd       int
	readErr     error
	discardLine bool
	out         [2048]byte
	outLen      int

	greeted        bool
	tlsEstablished bool
	authenticated  bool
	haveMail       bool
	mailSMTPUTF8   bool
	bdatStarted    bool
	bdatWriter     *io.PipeWriter
	bdatResult     chan error
	from           []byte

	recipientStore [][]byte
	recipients     int

	messageSize int64
	tooBig      bool

	sessionDeadline     time.Time
	transactionDeadline time.Time
	dataDeadline        time.Time
	drainDeadline       time.Time
	timeoutNotified     bool
}

type dataReader struct {
	session *serverSession
	readErr error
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

	if c.TLSConfig != nil {
		c.TLSConfig = c.TLSConfig.Clone()
	}

	lines := make([]ReplyLine, 0, 5)
	lines = append(lines, ReplyLine{Text: []byte(c.Hostname)})
	if c.MaxMessageSize >= 0 {
		lines = append(lines, ReplyLine{Text: []byte("SIZE " + strconv.FormatInt(c.MaxMessageSize, 10))})
	}

	lines = append(lines,
		ReplyLine{Text: []byte("PIPELINING")},
		ReplyLine{Text: []byte("ENHANCEDSTATUSCODES")},
		ReplyLine{Text: []byte("CHUNKING")},
	)
	if !c.Disable8BITMIME {
		lines = append(lines, ReplyLine{Text: []byte("8BITMIME")})
	}

	if !c.DisableSMTPUTF8 {
		lines = append(lines, ReplyLine{Text: []byte("SMTPUTF8")})
	}

	if !c.DisableDSN {
		lines = append(lines, ReplyLine{Text: []byte("DSN")})
	}

	if c.Authenticator != nil {
		lines = append(lines, ReplyLine{Text: []byte("AUTH PLAIN LOGIN")})
	}

	lines = append(lines, ReplyLine{Text: []byte("HELP")})

	srv := &Server{
		cfg:      c,
		greeting: c.Hostname + " ESMTP ready",
		heloText: c.Hostname,
		capLines: lines,
	}

	if c.TLSConfig != nil {
		srv.tlsCapLines = make([]ReplyLine, 0, len(lines)+1)
		srv.tlsCapLines = append(srv.tlsCapLines, lines...)
		srv.tlsCapLines = append(srv.tlsCapLines, ReplyLine{Text: []byte("STARTTLS")})
	}

	return srv
}

func (s *serverSession) effectiveDeadline() time.Time {
	deadline := s.sessionDeadline
	if !s.transactionDeadline.IsZero() && (deadline.IsZero() || s.transactionDeadline.Before(deadline)) {
		deadline = s.transactionDeadline
	}

	if !s.dataDeadline.IsZero() && (deadline.IsZero() || s.dataDeadline.Before(deadline)) {
		deadline = s.dataDeadline
	}

	if !s.drainDeadline.IsZero() && (deadline.IsZero() || s.drainDeadline.Before(deadline)) {
		deadline = s.drainDeadline
	}

	return deadline
}

func (s *serverSession) ioDeadline() time.Time {
	deadline := time.Now().Add(s.srv.cfg.Timeout)
	if overall := s.effectiveDeadline(); !overall.IsZero() && overall.Before(deadline) {
		deadline = overall
	}

	return deadline
}

func (s *serverSession) checkDeadline() error {
	deadline := s.effectiveDeadline()
	if !deadline.IsZero() && !time.Now().Before(deadline) {
		s.notifyTimeout()
		return errSessionTimeout
	}

	return nil
}

func (s *serverSession) notifyTimeout() {
	if s.timeoutNotified {
		return
	}

	s.timeoutNotified = true
	var out [MaxReplyLine]byte
	n, err := s.enc.encodeSimpleReply(out[:], 421, "4.4.1 Timeout")
	if err != nil {
		return
	}

	if err := s.writeAllUntil(out[:n], time.Now().Add(s.srv.cfg.Timeout)); err != nil &&
		!errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		log.Printf("smtp: write timeout reply: %v", err)
	}
}

func (s *serverSession) writeAllUntil(data []byte, deadline time.Time) error {
	if err := s.conn.SetWriteDeadline(deadline); err != nil {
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

func (s *serverSession) writeAll(data []byte) error {
	return s.writeAllUntil(data, s.ioDeadline())
}

func (s *serverSession) flushOut() error {
	if s.outLen == 0 {
		return nil
	}

	if err := s.writeAll(s.out[:s.outLen]); err != nil {
		return err
	}

	s.outLen = 0
	return nil
}

func (s *serverSession) sendSimple(code int, text string) error {
	needed := len(text) + 6
	if len(s.out)-s.outLen < needed {
		if err := s.flushOut(); err != nil {
			return err
		}
	}

	n, err := s.enc.encodeSimpleReply(s.out[s.outLen:], code, text)
	if err != nil {
		return err
	}

	s.outLen += n
	return nil
}

func (s *serverSession) sendCapabilities() error {
	reply := Reply{Code: 250, Lines: s.srv.capLines}
	if s.srv.cfg.TLSConfig != nil && !s.tlsEstablished {
		reply.Lines = s.srv.tlsCapLines
	}

	n, err := s.enc.EncodeReply(s.out[s.outLen:], &reply)
	if errors.Is(err, ErrBufferTooSmall) && s.outLen > 0 {
		if flushErr := s.flushOut(); flushErr != nil {
			return flushErr
		}

		n, err = s.enc.EncodeReply(s.out[:], &reply)
	}

	if err != nil {
		return err
	}

	s.outLen += n
	return nil
}

func (s *serverSession) prepareInput(minFree int) {
	if len(s.in) == 0 {
		s.in = make([]byte, 4096)
	}

	if s.inStart == s.inEnd {
		s.inStart = 0
		s.inEnd = 0
	}

	if len(s.in)-s.inEnd >= minFree {
		return
	}

	if s.inStart > 0 {
		n := copy(s.in, s.in[s.inStart:s.inEnd])
		s.inStart = 0
		s.inEnd = n
		if len(s.in)-s.inEnd >= minFree {
			return
		}
	}

	newSize := max(max(len(s.in)*2, s.inEnd+minFree), 4096)

	buf := make([]byte, newSize)
	copy(buf, s.in[:s.inEnd])
	s.in = buf
}

func (s *serverSession) input() []byte {
	return s.in[s.inStart:s.inEnd]
}

func (s *serverSession) consumeInput(n int) {
	s.inStart += n
	if s.inStart == s.inEnd {
		s.inStart = 0
		s.inEnd = 0
	}
}

func (s *serverSession) clearInput() {
	s.inStart = 0
	s.inEnd = 0
}

func (s *serverSession) readMore() error {
	if s.readErr != nil {
		return s.readErr
	}

	if err := s.conn.SetReadDeadline(s.ioDeadline()); err != nil {
		return err
	}

	if err := s.flushOut(); err != nil {
		return err
	}

	s.prepareInput(minInputRead)
	n, err := s.conn.Read(s.in[s.inEnd:])
	if n > 0 {
		s.inEnd += n
	}

	if err != nil {
		if n > 0 {
			s.readErr = err
			return nil
		}

		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			s.notifyTimeout()
			return errSessionTimeout
		}

		return err
	}

	return nil
}

func (s *serverSession) resetTransaction() {
	if s.bdatStarted {
		s.abortBDAT(io.ErrUnexpectedEOF)
	}

	s.haveMail = false
	s.mailSMTPUTF8 = false
	s.recipients = 0
	s.messageSize = 0
	s.tooBig = false
	s.dataDone = false
	s.dataErr = nil
	s.transactionDeadline = time.Time{}
	s.dataDeadline = time.Time{}
	s.drainDeadline = time.Time{}
}

func (s *serverSession) validateMailParams() (code int, text string, smtpUTF8 bool) {
	const maxInt64 = int64(1<<63 - 1)

	seenSize := false
	seenBody := false
	seenSMTPUTF8 := false
	seenRET := false
	seenENVID := false

	for i := range s.cmd.Params {
		p := &s.cmd.Params[i]
		switch {
		case s.enc.equalFold(p.Key, "SIZE"):
			if seenSize || s.srv.cfg.MaxMessageSize < 0 {
				return 555, "5.5.4 Unsupported MAIL parameter", false
			}

			seenSize = true
			if !p.HasValue || len(p.Value) == 0 || len(p.Value) > 20 {
				return 501, "5.5.4 SIZE requires a numeric value", false
			}

			var size int64
			for _, x := range p.Value {
				if x < '0' || x > '9' {
					return 501, "5.5.4 SIZE requires a numeric value", false
				}

				digit := int64(x - '0')
				if size > (maxInt64-digit)/10 {
					return 552, "5.3.4 Message size exceeds fixed maximum message size", false
				}

				size = size*10 + digit
			}

			if size > s.srv.cfg.MaxMessageSize {
				return 552, "5.3.4 Message size exceeds fixed maximum message size", false
			}

		case s.enc.equalFold(p.Key, "BODY"):
			if s.srv.cfg.Disable8BITMIME || seenBody {
				return 555, "5.5.4 Unsupported MAIL parameter", false
			}

			seenBody = true
			if !p.HasValue || len(p.Value) == 0 {
				return 501, "5.5.4 BODY requires a value", false
			}

			switch {
			case s.enc.equalFold(p.Value, "7BIT"), s.enc.equalFold(p.Value, "8BITMIME"):
			case s.enc.equalFold(p.Value, "BINARYMIME"):
				return 555, "5.5.4 BINARYMIME not supported", false
			default:
				return 501, "5.5.4 Invalid BODY value", false
			}

		case s.enc.equalFold(p.Key, "SMTPUTF8"):
			if s.srv.cfg.DisableSMTPUTF8 || seenSMTPUTF8 {
				return 555, "5.5.4 Unsupported MAIL parameter", false
			}

			seenSMTPUTF8 = true
			if p.HasValue {
				return 501, "5.5.4 SMTPUTF8 does not take a value", false
			}

			smtpUTF8 = true

		case s.enc.equalFold(p.Key, "RET"):
			if s.srv.cfg.DisableDSN || seenRET {
				return 555, "5.5.4 Unsupported MAIL parameter", false
			}

			seenRET = true
			if !p.HasValue || len(p.Value) == 0 {
				return 501, "5.5.4 RET requires a value", false
			}

			if !s.enc.equalFold(p.Value, "FULL") && !s.enc.equalFold(p.Value, "HDRS") {
				return 501, "5.5.4 Invalid RET value", false
			}

		case s.enc.equalFold(p.Key, "ENVID"):
			if s.srv.cfg.DisableDSN || seenENVID {
				return 555, "5.5.4 Unsupported MAIL parameter", false
			}

			seenENVID = true
			if !p.HasValue || len(p.Value) == 0 {
				return 501, "5.5.4 ENVID requires a value", false
			}

		default:
			return 555, "5.5.4 Unsupported MAIL parameter", false
		}
	}

	return 0, "", smtpUTF8
}

func (s *serverSession) validateNotify(value []byte) (code int, text string) {
	seenSuccess := false
	seenFailure := false
	seenDelay := false
	seenNever := false
	tokens := 0

	for pos := 0; pos <= len(value); {
		idx := bytes.IndexByte(value[pos:], ',')
		var token []byte
		if idx < 0 {
			token = value[pos:]
			pos = len(value) + 1
		} else {
			token = value[pos : pos+idx]
			pos += idx + 1
		}

		if len(token) == 0 {
			return 501, "5.5.4 Invalid NOTIFY value"
		}

		tokens++
		switch {
		case s.enc.equalFold(token, "NEVER"):
			if seenNever || tokens != 1 {
				return 501, "5.5.4 Invalid NOTIFY value"
			}

			seenNever = true
		case s.enc.equalFold(token, "SUCCESS"):
			if seenNever || seenSuccess {
				return 501, "5.5.4 Invalid NOTIFY value"
			}

			seenSuccess = true
		case s.enc.equalFold(token, "FAILURE"):
			if seenNever || seenFailure {
				return 501, "5.5.4 Invalid NOTIFY value"
			}

			seenFailure = true
		case s.enc.equalFold(token, "DELAY"):
			if seenNever || seenDelay {
				return 501, "5.5.4 Invalid NOTIFY value"
			}

			seenDelay = true
		default:
			return 501, "5.5.4 Invalid NOTIFY value"
		}
	}

	if tokens == 0 || (seenNever && tokens != 1) {
		return 501, "5.5.4 Invalid NOTIFY value"
	}

	return 0, ""
}

func (s *serverSession) validateRcptParams() (code int, text string) {
	if len(s.cmd.Params) == 0 {
		return 0, ""
	}

	if s.srv.cfg.DisableDSN {
		return 555, "5.5.4 Unsupported RCPT parameter"
	}

	seenNotify := false
	seenORCPT := false

	for i := range s.cmd.Params {
		p := &s.cmd.Params[i]
		switch {
		case s.enc.equalFold(p.Key, "NOTIFY"):
			if seenNotify {
				return 555, "5.5.4 Unsupported RCPT parameter"
			}

			seenNotify = true
			if !p.HasValue || len(p.Value) == 0 {
				return 501, "5.5.4 NOTIFY requires a value"
			}

			if code, text = s.validateNotify(p.Value); code != 0 {
				return code, text
			}

		case s.enc.equalFold(p.Key, "ORCPT"):
			if seenORCPT {
				return 555, "5.5.4 Unsupported RCPT parameter"
			}

			seenORCPT = true
			if !p.HasValue || len(p.Value) == 0 {
				return 501, "5.5.4 ORCPT requires a value"
			}

			idx := bytes.IndexByte(p.Value, ';')
			if idx <= 0 || idx == len(p.Value)-1 {
				return 501, "5.5.4 Invalid ORCPT value"
			}

		default:
			return 555, "5.5.4 Unsupported RCPT parameter"
		}
	}

	return 0, ""
}

func (*serverSession) hasNonASCII(b []byte) bool {
	for _, x := range b {
		if x >= 0x80 {
			return true
		}
	}

	return false
}

func (s *serverSession) startDrainDeadline() {
	if s.srv.cfg.DrainTimeout > 0 && s.drainDeadline.IsZero() {
		s.drainDeadline = time.Now().Add(s.srv.cfg.DrainTimeout)
	}
}

func (s *serverSession) accountMessageBytes(written int) {
	if written == 0 || s.tooBig {
		return
	}

	limit := s.srv.cfg.MaxMessageSize
	if limit >= 0 && int64(written) > limit-s.messageSize {
		s.tooBig = true
		s.startDrainDeadline()
		return
	}

	s.messageSize += int64(written)
}

func (*serverSession) dataReadError(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) || errors.Is(err, net.ErrClosed) {
		return io.ErrUnexpectedEOF
	}

	return err
}

func (r *dataReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	if r.readErr != nil {
		return 0, r.readErr
	}

	for {
		if err := r.session.checkDeadline(); err != nil {
			r.session.dataErr = err
			r.done = true
			return 0, err
		}

		if r.session.tooBig {
			return 0, ErrMessageTooLarge
		}

		if r.done {
			return 0, io.EOF
		}

		in := r.session.input()
		if len(in) == 0 {
			if err := r.session.readMore(); err != nil {
				dataErr := r.session.dataReadError(err)
				r.session.dataErr = dataErr
				r.readErr = dataErr
				r.done = true
				return 0, dataErr
			}

			continue
		}

		consumed, written, done, err := r.session.dec.DecodeData(p, in)
		r.session.consumeInput(consumed)
		if errors.Is(err, ErrBufferTooSmall) {
			if consumed == 0 && written == 0 {
				r.session.dataErr = err
				return 0, err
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
			return 0, ErrMessageTooLarge
		}

		if written > 0 {
			return written, nil
		}
	}
}

func (s *serverSession) drainData() error {
	for {
		if err := s.checkDeadline(); err != nil {
			return err
		}

		if s.dataDone {
			return nil
		}

		in := s.input()
		if len(in) == 0 {
			if err := s.readMore(); err != nil {
				return s.dataReadError(err)
			}

			continue
		}

		for len(s.input()) > 0 {
			in = s.input()
			consumed, written, done, err := s.dec.DecodeData(s.discardBuf[:], in)
			s.consumeInput(consumed)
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
	if replyErr, ok := errors.AsType[*ReplyError](handlerErr); ok {
		switch {
		case replyErr == nil:
			log.Printf("smtp: invalid handler ReplyError: nil")
		case replyErr.Code/100 != 4 && replyErr.Code/100 != 5:
			log.Printf("smtp: invalid handler ReplyError code %d", replyErr.Code)
		default:
			err := s.sendSimple(replyErr.Code, replyErr.Text)
			if err == nil {
				return nil
			}

			log.Printf("smtp: invalid handler ReplyError %d text %q: %v", replyErr.Code, replyErr.Text, err)
		}
	}

	return s.sendSimple(451, "4.3.0 Temporary handler failure")
}

func (s *serverSession) abortBDAT(err error) {
	if s.bdatWriter != nil {
		if closeErr := s.bdatWriter.CloseWithError(err); closeErr != nil && !errors.Is(closeErr, io.ErrClosedPipe) {
			log.Printf("smtp: close BDAT writer: %v", closeErr)
		}

		s.bdatWriter = nil
	}

	if s.bdatResult != nil {
		if resultErr := <-s.bdatResult; resultErr != nil &&
			!errors.Is(resultErr, io.ErrUnexpectedEOF) &&
			!errors.Is(resultErr, ErrMessageTooLarge) {
			log.Printf("smtp: BDAT handler: %v", resultErr)
		}

		s.bdatResult = nil
	}

	s.bdatStarted = false
}

func (s *serverSession) runBDATHandler(ctx context.Context, env Envelope, reader *io.PipeReader, result chan<- error) {
	err := s.invokeHandler(ctx, env, reader)
	if closeErr := reader.CloseWithError(err); closeErr != nil && !errors.Is(closeErr, io.ErrClosedPipe) {
		log.Printf("smtp: close BDAT reader: %v", closeErr)
	}

	result <- err
}

func (s *serverSession) readBDATChunk(size int64) error {
	remaining := size
	for remaining > 0 {
		if err := s.checkDeadline(); err != nil {
			return err
		}

		in := s.input()
		if len(in) == 0 {
			if err := s.readMore(); err != nil {
				return err
			}

			continue
		}

		n := min(int64(len(in)), remaining)

		chunk := in[:int(n)]
		s.consumeInput(int(n))
		remaining -= n
		s.accountMessageBytes(int(n))

		if s.bdatWriter != nil && !s.tooBig {
			if _, err := s.bdatWriter.Write(chunk); err != nil {
				s.bdatWriter = nil
			}
		}
	}

	return nil
}

func (s *serverSession) handleBDAT(ctx context.Context) error {
	const maxInt64 = int64(1<<63 - 1)

	if !s.haveMail || s.recipients == 0 {
		return s.sendSimple(503, "5.5.1 Need RCPT command first")
	}

	arg := s.cmd.Argument
	digits := arg
	last := false
	if before, after, ok := bytes.Cut(arg, []byte{' '}); ok {
		digits = before
		last = s.enc.equalFold(after, "LAST")
	}

	var size int64
	for _, b := range digits {
		digit := int64(b - '0')
		if size > (maxInt64-digit)/10 {
			if err := s.sendSimple(552, "5.3.4 Message size exceeds fixed maximum message size"); err != nil {
				return err
			}

			return errInvalidData
		}

		size = size*10 + digit
	}

	limit := s.srv.cfg.MaxMessageSize
	wouldExceed := limit >= 0 && (size > limit || s.messageSize > limit-size)
	if wouldExceed {
		s.startDrainDeadline()
		if s.bdatStarted {
			s.abortBDAT(ErrMessageTooLarge)
		}

		if err := s.readBDATChunk(size); err != nil {
			return err
		}

		s.resetTransaction()
		return s.sendSimple(552, "5.3.4 Message size exceeds fixed maximum message size")
	}

	if !s.bdatStarted {
		s.bdatStarted = true
		if s.srv.cfg.DataTimeout > 0 {
			s.dataDeadline = time.Now().Add(s.srv.cfg.DataTimeout)
		}

		if s.srv.cfg.Handler != nil {
			pr, pw := io.Pipe()
			result := make(chan error, 1)
			env := Envelope{
				From:       s.from,
				Recipients: s.recipientStore[:s.recipients],
			}
			s.bdatWriter = pw
			s.bdatResult = result
			go s.runBDATHandler(ctx, env, pr, result)
		}
	}

	if err := s.readBDATChunk(size); err != nil {
		return err
	}

	if s.tooBig {
		s.abortBDAT(ErrMessageTooLarge)
		s.resetTransaction()
		return s.sendSimple(552, "5.3.4 Message size exceeds fixed maximum message size")
	}

	if !last {
		return s.sendSimple(250, "2.0.0 OK")
	}

	var handlerErr error
	if s.bdatResult != nil {
		if s.bdatWriter != nil {
			if err := s.bdatWriter.Close(); err != nil && !errors.Is(err, io.ErrClosedPipe) {
				log.Printf("smtp: close BDAT writer: %v", err)
			}

			s.bdatWriter = nil
		}

		handlerErr = <-s.bdatResult
		s.bdatResult = nil
	}

	s.bdatStarted = false
	s.resetTransaction()

	if handlerErr != nil {
		return s.sendHandlerError(handlerErr)
	}

	return s.sendSimple(250, "2.0.0 Message accepted")
}

//nolint:gocritic // Deferred method must update the caller's named error result.
func (*serverSession) recoverHandlerPanic(err *error) {
	//nolint:revive // AGENTS.md rule 9 forbids anonymous deferred functions; this method is invoked via defer.
	if r := recover(); r != nil {
		log.Printf("smtp: message handler panic: %v\n%s", r, debug.Stack())
		*err = errHandlerPanic
	}
}

func (s *serverSession) invokeHandler(ctx context.Context, env Envelope, data io.Reader) (err error) {
	if deadline := s.effectiveDeadline(); !deadline.IsZero() {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}

	defer s.recoverHandlerPanic(&err)
	return s.srv.cfg.Handler.HandleMessage(ctx, env, data)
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

	if s.srv.cfg.DataTimeout > 0 {
		s.dataDeadline = time.Now().Add(s.srv.cfg.DataTimeout)
	}

	reader := dataReader{session: s}
	var handlerErr error
	if s.srv.cfg.Handler != nil {
		env := Envelope{
			From:       s.from,
			Recipients: s.recipientStore[:s.recipients],
		}
		handlerErr = s.invokeHandler(ctx, env, &reader)
	}

	var drainErr error
	if s.dataErr == nil && !s.dataDone {
		drainErr = s.drainData()
		if drainErr != nil {
			s.dataErr = drainErr
		}
	}

	dataErr := s.dataErr
	if dataErr != nil {
		switch {
		case errors.Is(dataErr, ErrInvalidSyntax):
			if err := s.sendSimple(500, "5.5.2 Syntax error"); err != nil {
				return err
			}

			return errInvalidData
		case errors.Is(dataErr, ErrLimitExceeded):
			if err := s.sendSimple(552, "5.3.4 Message size exceeds fixed maximum message size"); err != nil {
				return err
			}

			return errInvalidData
		default:
			return dataErr
		}
	}

	if err := s.checkDeadline(); err != nil {
		return err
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

func (s *serverSession) handleStartTLS(ctx context.Context) error {
	if s.srv.cfg.TLSConfig == nil {
		return s.sendSimple(502, "5.5.1 STARTTLS not supported")
	}

	if s.tlsEstablished {
		return s.sendSimple(503, "5.5.1 TLS already active")
	}

	if !s.greeted || s.haveMail {
		return s.sendSimple(503, "5.5.1 Bad sequence of commands")
	}

	if err := s.sendSimple(220, "2.0.0 Ready to start TLS"); err != nil {
		return err
	}

	if err := s.flushOut(); err != nil {
		return err
	}

	s.clearInput()
	s.discardLine = false

	tlsConn := tls.Server(s.conn, s.srv.cfg.TLSConfig)
	if err := tlsConn.SetDeadline(time.Now().Add(s.srv.cfg.Timeout)); err != nil {
		return err
	}

	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return err
	}

	if err := tlsConn.SetDeadline(time.Time{}); err != nil {
		return err
	}

	s.conn = tlsConn
	s.tlsEstablished = true
	s.authenticated = false
	s.greeted = false
	s.resetTransaction()
	return nil
}

func (s *serverSession) readAuthResponse() ([]byte, error) {
	for {
		in := s.input()
		if len(in) == 0 {
			if err := s.readMore(); err != nil {
				return nil, err
			}

			continue
		}

		for i := range in {
			if in[i] == '\n' {
				if i == 0 || in[i-1] != '\r' {
					return nil, ErrInvalidSyntax
				}

				line := in[:i-1]
				s.consumeInput(i + 1)
				return line, nil
			}

			if in[i] == '\r' && i+1 < len(in) && in[i+1] != '\n' {
				return nil, ErrInvalidSyntax
			}
		}

		if len(in) >= MaxCommandLine {
			return nil, ErrLimitExceeded
		}

		if err := s.readMore(); err != nil {
			return nil, err
		}
	}
}

func (s *serverSession) readAuthLine() ([]byte, error) {
	line, err := s.readAuthResponse()
	if err == nil {
		return line, nil
	}

	if errors.Is(err, ErrInvalidSyntax) || errors.Is(err, ErrLimitExceeded) {
		if wErr := s.sendSimple(500, "5.5.2 Syntax error"); wErr != nil {
			return nil, wErr
		}

		return nil, errInvalidData
	}

	return nil, err
}

func (*serverSession) decodeAuthResponse(line []byte) ([]byte, error) {
	if bytes.Equal(line, []byte("=")) {
		return nil, nil
	}

	return base64.StdEncoding.DecodeString(string(line))
}

func (s *serverSession) finishAuth(ctx context.Context, mechanism, username, password string) error {
	if err := s.srv.cfg.Authenticator.Authenticate(ctx, mechanism, username, password); err != nil {
		return s.sendSimple(535, "5.7.8 Authentication credentials invalid")
	}

	s.authenticated = true
	s.resetTransaction()
	return s.sendSimple(235, "2.7.0 Authentication successful")
}

func (s *serverSession) handleAuth(ctx context.Context) error {
	if s.srv.cfg.Authenticator == nil {
		return s.sendSimple(502, "5.5.1 AUTH not supported")
	}

	if s.authenticated {
		return s.sendSimple(503, "5.5.1 Already authenticated")
	}

	if !s.greeted || s.haveMail {
		return s.sendSimple(503, "5.5.1 Bad sequence of commands")
	}

	mechanism, initial, hasInitial := strings.Cut(string(s.cmd.Argument), " ")
	mechanism = strings.ToUpper(mechanism)
	if mechanism != "PLAIN" && mechanism != "LOGIN" {
		return s.sendSimple(504, "5.5.4 Unrecognized authentication type")
	}

	var response []byte
	if hasInitial && initial != "" && initial != "=" {
		decoded, err := s.decodeAuthResponse([]byte(initial))
		if err != nil {
			return s.sendSimple(501, "5.5.2 Invalid base64")
		}

		response = decoded
	}

	if mechanism == "PLAIN" {
		if !hasInitial {
			if err := s.sendSimple(334, ""); err != nil {
				return err
			}

			line, err := s.readAuthLine()
			if err != nil {
				return err
			}

			decoded, err := s.decodeAuthResponse(line)
			if err != nil {
				return s.sendSimple(501, "5.5.2 Invalid base64")
			}

			response = decoded
		}

		parts := strings.Split(string(response), "\x00")
		if len(parts) != 3 || parts[1] == "" {
			return s.sendSimple(535, "5.7.8 Authentication credentials invalid")
		}

		return s.finishAuth(ctx, "PLAIN", parts[1], parts[2])
	}

	username := response
	if !hasInitial || initial == "" {
		if err := s.sendSimple(334, "VXNlcm5hbWU6"); err != nil {
			return err
		}

		line, err := s.readAuthLine()
		if err != nil {
			return err
		}

		decoded, err := s.decodeAuthResponse(line)
		if err != nil {
			return s.sendSimple(501, "5.5.2 Invalid base64")
		}

		username = decoded
	}

	if err := s.sendSimple(334, "UGFzc3dvcmQ6"); err != nil {
		return err
	}

	line, err := s.readAuthLine()
	if err != nil {
		return err
	}

	password, err := s.decodeAuthResponse(line)
	if err != nil {
		return s.sendSimple(501, "5.5.2 Invalid base64")
	}

	return s.finishAuth(ctx, "LOGIN", string(username), string(password))
}

func (s *serverSession) handleCommand(ctx context.Context) (bool, error) {
	cmd := s.cmd.Verb
	switch {
	case s.enc.equalFold(cmd, "EHLO"):
		s.greeted = true
		s.resetTransaction()
		return false, s.sendCapabilities()

	case s.enc.equalFold(cmd, "HELO"):
		s.greeted = true
		s.resetTransaction()
		return false, s.sendSimple(250, s.srv.heloText)

	case s.enc.equalFold(cmd, "MAIL"):
		if !s.greeted || s.haveMail {
			return false, s.sendSimple(503, "5.5.1 Bad sequence of commands")
		}

		if s.srv.cfg.RequireAuth && !s.authenticated {
			return false, s.sendSimple(530, "5.7.0 Authentication required")
		}

		code, text, smtpUTF8 := s.validateMailParams()
		if code != 0 {
			return false, s.sendSimple(code, text)
		}

		if s.hasNonASCII(s.cmd.Path) && !smtpUTF8 {
			return false, s.sendSimple(553, "5.6.7 Non-ASCII address requires SMTPUTF8")
		}

		s.mailSMTPUTF8 = smtpUTF8
		s.haveMail = true
		s.recipients = 0
		s.from = append(s.from[:0], s.cmd.Path...)
		if s.srv.cfg.TransactionTimeout > 0 {
			s.transactionDeadline = time.Now().Add(s.srv.cfg.TransactionTimeout)
		}

		return false, s.sendSimple(250, "2.1.0 Sender OK")

	case s.enc.equalFold(cmd, "RCPT"):
		if !s.haveMail {
			return false, s.sendSimple(503, "5.5.1 Need MAIL command first")
		}

		if s.bdatStarted {
			return false, s.sendSimple(503, "5.5.1 Bad sequence of commands")
		}

		if code, text := s.validateRcptParams(); code != 0 {
			return false, s.sendSimple(code, text)
		}

		if s.hasNonASCII(s.cmd.Path) && !s.mailSMTPUTF8 {
			return false, s.sendSimple(553, "5.6.7 Non-ASCII address requires SMTPUTF8")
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

	case s.enc.equalFold(cmd, "DATA"):
		if !s.haveMail || s.recipients == 0 {
			return false, s.sendSimple(503, "5.5.1 Need RCPT command first")
		}

		if s.bdatStarted {
			return false, s.sendSimple(503, "5.5.1 Bad sequence of commands")
		}

		return false, s.processData(ctx)

	case s.enc.equalFold(cmd, "RSET"):
		s.resetTransaction()
		return false, s.sendSimple(250, "2.0.0 Reset")

	case s.enc.equalFold(cmd, "NOOP"):
		return false, s.sendSimple(250, "2.0.0 OK")

	case s.enc.equalFold(cmd, "VRFY"):
		return false, s.sendSimple(252, "2.0.0 Cannot VRFY user, but will accept message")

	case s.enc.equalFold(cmd, "EXPN"):
		return false, s.sendSimple(502, "5.5.1 EXPN not implemented")

	case s.enc.equalFold(cmd, "HELP"):
		return false, s.sendSimple(214, "2.0.0 Commands: EHLO HELO MAIL RCPT DATA RSET NOOP VRFY EXPN HELP QUIT")

	case s.enc.equalFold(cmd, "STARTTLS"):
		return false, s.handleStartTLS(ctx)

	case s.enc.equalFold(cmd, "AUTH"):
		return false, s.handleAuth(ctx)

	case s.enc.equalFold(cmd, "BDAT"):
		return false, s.handleBDAT(ctx)

	case s.enc.equalFold(cmd, "QUIT"):
		return true, s.sendSimple(221, "2.0.0 Bye")

	default:
		return false, s.sendSimple(502, "5.5.1 Command not implemented")
	}
}

func (s *serverSession) serve(ctx context.Context) error {
	defer s.abortBDAT(io.ErrUnexpectedEOF)
	s.dec = *NewDecoder(WithSMTPUTF8(true))

	if s.srv.cfg.SessionTimeout > 0 {
		s.sessionDeadline = time.Now().Add(s.srv.cfg.SessionTimeout)
	}

	if err := s.sendSimple(220, s.srv.greeting); err != nil {
		return err
	}

	if err := s.flushOut(); err != nil {
		return err
	}

	for {
		if err := s.checkDeadline(); err != nil {
			return err
		}

		in := s.input()
		if len(in) == 0 {
			if err := s.readMore(); err != nil {
				return err
			}

			continue
		}

		if s.discardLine {
			idx := bytes.IndexByte(in, '\n')
			if idx < 0 {
				s.clearInput()
				continue
			}

			s.consumeInput(idx + 1)
			s.discardLine = false
			continue
		}

		consumed, err := s.dec.DecodeCommandLine(in, &s.cmd, s.params[:])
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

			s.discardLine = true
			continue
		}

		s.consumeInput(consumed)

		var quit bool
		quit, err = s.handleCommand(ctx)
		if err != nil {
			if flushErr := s.flushOut(); flushErr != nil {
				return flushErr
			}

			return err
		}

		if quit {
			return s.flushOut()
		}
	}
}

func (*Server) finishConn(conn net.Conn) {
	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		log.Printf("smtp: close %s: %v", conn.RemoteAddr(), err)
	}
}

func (r *serverRun) finishConn(conn net.Conn) {
	r.mu.Lock()
	delete(r.conns, conn)
	r.mu.Unlock()

	r.srv.finishConn(conn)
}

func (r *serverRun) handleConn(ctx context.Context, conn net.Conn) {
	defer r.wg.Done()
	defer r.finishConn(conn)

	sess := &serverSession{
		srv:  r.srv,
		conn: conn,
	}
	if err := sess.serve(ctx); err != nil &&
		!errors.Is(err, io.EOF) &&
		!errors.Is(err, io.ErrUnexpectedEOF) &&
		!errors.Is(err, net.ErrClosed) &&
		!errors.Is(err, errInvalidData) &&
		!errors.Is(err, errSessionTimeout) {
		log.Printf("smtp: session %s: %v", conn.RemoteAddr(), err)
	}
}

func (r *serverRun) shutdown() {
	r.mu.Lock()
	if r.closing {
		r.mu.Unlock()
		return
	}

	r.closing = true
	conns := make([]net.Conn, 0, len(r.conns))
	for conn := range r.conns {
		conns = append(conns, conn)
	}

	r.mu.Unlock()

	if err := r.ln.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("smtp: close listener: %v", err)
	}

	for _, conn := range conns {
		if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
			log.Printf("smtp: close %s: %v", conn.RemoteAddr(), err)
		}
	}
}

func (r *serverRun) watchContext(ctx context.Context, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)

	select {
	case <-ctx.Done():
		r.shutdown()
	case <-stop:
	}
}

func (*Server) rejectConn(conn net.Conn) {
	var out [MaxReplyLine]byte
	var enc Encoder
	reply := Reply{Code: 421, Text: []byte("4.3.2 Too many connections")}
	n, err := enc.EncodeReply(out[:], &reply)
	if err == nil {
		if err = conn.SetWriteDeadline(time.Now().Add(time.Second)); err == nil {
			_, err = conn.Write(out[:n])
		}
	}

	if err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		log.Printf("smtp: reject %s: %v", conn.RemoteAddr(), err)
	}

	if err := conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.ErrClosedPipe) {
		log.Printf("smtp: close %s: %v", conn.RemoteAddr(), err)
	}
}

func (r *serverRun) acceptLoop(ctx context.Context) error {
	var delay time.Duration

	for {
		conn, err := r.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return err
			}

			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay < time.Second {
					delay *= 2
					if delay > time.Second {
						delay = time.Second
					}
				}

				timer := time.NewTimer(delay)
				select {
				case <-ctx.Done():
					timer.Stop()
					return net.ErrClosed
				case <-timer.C:
				}

				continue
			}

			return err
		}

		delay = 0

		r.mu.Lock()
		if r.closing {
			r.mu.Unlock()
			r.srv.finishConn(conn)
			return net.ErrClosed
		}

		if r.srv.cfg.MaxConnections > 0 && len(r.conns) >= r.srv.cfg.MaxConnections {
			r.mu.Unlock()
			r.srv.rejectConn(conn)
			continue
		}

		r.conns[conn] = struct{}{}
		r.wg.Add(1)
		r.mu.Unlock()

		go r.handleConn(ctx, conn)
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
// finish, and returns nil. Serve takes ownership of ln and closes it before
// returning on every path after it has accepted the run; if another Serve is
// already active, Serve returns errServerServing without closing ln and the
// caller retains ownership. Handlers receive a context canceled on every stop
// path before Serve waits for them.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	if ctx == nil || ln == nil {
		return ErrInvalidArgument
	}

	runCtx, cancel := context.WithCancel(ctx)
	run := &serverRun{
		srv:    s,
		ln:     ln,
		cancel: cancel,
		conns:  make(map[net.Conn]struct{}),
	}

	s.mu.Lock()
	if s.run != nil {
		s.mu.Unlock()
		cancel()
		return errServerServing
	}

	s.run = run
	s.mu.Unlock()

	stop := make(chan struct{})
	watcherDone := make(chan struct{})
	go run.watchContext(runCtx, stop, watcherDone)

	err := run.acceptLoop(runCtx)
	close(stop)
	<-watcherDone
	run.cancel()
	run.shutdown()
	run.wg.Wait()

	s.mu.Lock()
	if s.run == run {
		s.run = nil
	}
	s.mu.Unlock()

	if ctx.Err() != nil && (err == nil || errors.Is(err, net.ErrClosed)) {
		return nil
	}

	return err
}

// ListenAndServe listens on addr and calls Serve. It is equivalent to creating
// the listener with net.Listen("tcp", addr) followed by Serve. If the Server
// is already serving, the newly opened listener is closed before returning
// errServerServing.
func (s *Server) ListenAndServe(ctx context.Context, addr string) error {
	if ctx == nil {
		return ErrInvalidArgument
	}

	s.mu.Lock()
	busy := s.run != nil
	s.mu.Unlock()
	if busy {
		return errServerServing
	}

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}

	err = s.Serve(ctx, ln)
	if errors.Is(err, errServerServing) {
		if closeErr := ln.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
			log.Printf("smtp: close listener: %v", closeErr)
		}
	}

	return err
}

// ServeConn runs one SMTP session over conn, closes conn when the session
// ends, and returns session-level errors (transport errors, DATA stream
// errors, timeouts). MessageHandler errors are normally encoded as SMTP replies
// (including fallback 451) and the session continues; they are not returned by
// ServeConn. A single MessageHandler instance may be called concurrently by
// different connections and must be safe for concurrent use. Conn must be a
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
