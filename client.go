package smtp

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	defaultClientTimeout = 30 * time.Second
	minInputRead         = 512
)

// ClientConfig configures a Client. The zero value uses LocalName "localhost"
// and a 30-second per-operation deadline, with automatic RSET recovery enabled.
type ClientConfig struct {
	// LocalName is the domain sent in EHLO or HELO when the method receives an
	// empty domain. Defaults to "localhost".
	LocalName string

	// Timeout is applied as a network deadline before each read and write.
	// Values <= 0 use the default 30 seconds.
	Timeout time.Duration

	// DisableAutoRSET disables the automatic RSET attempted by Send and
	// SendMessage after pre-DATA transaction failures. The original error is
	// still returned and transport/protocol failures still close the
	// connection, but the caller becomes responsible for resetting or
	// discarding the transaction. Low-level methods never auto-reset.
	DisableAutoRSET bool
}

// Capability is one ESMTP extension advertised in a successful EHLO reply.
// Keyword is canonicalized to uppercase; Params is the parameter text after
// the keyword with leading/trailing whitespace removed.
type Capability struct {
	Keyword string
	Params  string
}

// Client is a lightweight SMTP client session over a caller-supplied net.Conn.
// It uses the zero-allocation command, reply, and DATA codecs and keeps all
// per-session buffers internally for reuse. A Client is not safe for concurrent
// use. Call Close when done.
//
// Reply text and other views returned by LastReply alias internal buffers and
// remain valid only until the next client operation that reads a reply.
// Parsed EHLO capabilities are copied strings and remain valid until the next
// EHLO, HELO, or RSET.
type Client struct {
	conn            net.Conn
	timeout         time.Duration
	localName       string
	disableAutoRSET bool

	capabilities []Capability

	in      []byte
	inStart int
	inEnd   int
	readErr error

	reply Reply
	lines [32]ReplyLine
	enc   Encoder
	dec   Decoder

	out     [MaxCommandLine]byte
	dataIn  [4096]byte
	dataOut [8192]byte
}

// NewClient returns a Client using conn and the optional configuration.
// Conn must be a reliable byte stream such as TCP, TLS, a Unix stream socket,
// or net.Pipe; datagram transports such as UDP are unsupported. At most one
// configuration is used; omitted or zero fields use defaults. NewClient performs
// no network I/O; call ReadGreeting before sending commands.
func NewClient(conn net.Conn, cfg ...ClientConfig) *Client {
	var c ClientConfig
	if len(cfg) > 0 {
		c = cfg[0]
	}

	if c.LocalName == "" {
		c.LocalName = "localhost"
	}

	if c.Timeout <= 0 {
		c.Timeout = defaultClientTimeout
	}

	client := &Client{
		conn:            conn,
		timeout:         c.Timeout,
		localName:       c.LocalName,
		disableAutoRSET: c.DisableAutoRSET,
		in:              make([]byte, 4096),
	}
	client.enc = *NewEncoder(WithSMTPUTF8(true))
	return client
}

func (c *Client) writeAll(data []byte) error {
	if c.conn == nil {
		return ErrInvalidArgument
	}

	if err := c.conn.SetWriteDeadline(time.Now().Add(c.timeout)); err != nil {
		return err
	}

	for len(data) > 0 {
		n, err := c.conn.Write(data)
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

func (c *Client) prepareInput(minFree int) {
	if len(c.in) == 0 {
		c.in = make([]byte, 4096)
	}

	if c.inStart == c.inEnd {
		c.inStart = 0
		c.inEnd = 0
	}

	if len(c.in)-c.inEnd >= minFree {
		return
	}

	if c.inStart > 0 {
		n := copy(c.in, c.in[c.inStart:c.inEnd])
		c.inStart = 0
		c.inEnd = n
		if len(c.in)-c.inEnd >= minFree {
			return
		}
	}

	newSize := max(max(len(c.in)*2, c.inEnd+minFree), 4096)

	buf := make([]byte, newSize)
	copy(buf, c.in[:c.inEnd])
	c.in = buf
}

func (c *Client) input() []byte {
	return c.in[c.inStart:c.inEnd]
}

func (c *Client) consumeInput(n int) {
	c.inStart += n
	if c.inStart == c.inEnd {
		c.inStart = 0
		c.inEnd = 0
	}
}

func (c *Client) readMore() error {
	if c.conn == nil {
		return ErrInvalidArgument
	}

	if c.readErr != nil {
		return c.readErr
	}

	if err := c.conn.SetReadDeadline(time.Now().Add(c.timeout)); err != nil {
		return err
	}

	c.prepareInput(minInputRead)
	n, err := c.conn.Read(c.in[c.inEnd:])
	if n > 0 {
		c.inEnd += n
	}

	if err != nil {
		if n > 0 {
			c.readErr = err
			return nil
		}

		return err
	}

	return nil
}

func (c *Client) execute(cmd *CommandLine) (bool, error) {
	n, err := c.enc.EncodeCommandLine(c.out[:], cmd)
	if err != nil {
		return true, err
	}

	if writeErr := c.writeAll(c.out[:n]); writeErr != nil {
		return false, writeErr
	}

	if readErr := c.readReplyPacket(); readErr != nil {
		return false, readErr
	}

	return true, nil
}

func (c *Client) writePipelined(commands []CommandLine) error {
	var tmp [MaxCommandLine]byte
	buf := c.dataOut[:0]

	for i := range commands {
		n, err := c.enc.EncodeCommandLine(tmp[:], &commands[i])
		if err != nil {
			return err
		}

		buf = append(buf, tmp[:n]...)
	}

	if err := c.writeAll(buf); err != nil {
		c.closeConn()
		return err
	}

	return nil
}

func (c *Client) closeConn() {
	if c.conn == nil {
		return
	}

	if err := c.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("smtp: client close connection: %v", err)
	}

	c.conn = nil
}

func (c *Client) recoverTransaction(err error, healthy bool) error {
	if healthy {
		if replyErr, ok := errors.AsType[*ReplyError](err); ok && replyErr.Code == 421 {
			healthy = false
		}
	}

	if !healthy {
		c.closeConn()
		return err
	}

	if c.disableAutoRSET {
		return err
	}

	if resetErr := c.Rset(); resetErr != nil {
		c.closeConn()
	}

	return err
}

func (c *Client) executeMailFrom(from string, params []Parameter) (bool, error) {
	cmd := CommandLine{Verb: CommandMAIL, Path: []byte(from), Params: params}
	healthy, err := c.execute(&cmd)
	if err != nil {
		return healthy, err
	}

	return true, c.expect2xx()
}

func (c *Client) executeRcptTo(to string, params []Parameter) (bool, error) {
	cmd := CommandLine{Verb: CommandRCPT, Path: []byte(to), Params: params}
	healthy, err := c.execute(&cmd)
	if err != nil {
		return healthy, err
	}

	return true, c.expect2xx()
}

func (c *Client) readReplyPacket() error {
	for {
		consumed, err := c.dec.DecodeReply(c.input(), &c.reply, c.lines[:])
		if errors.Is(err, ErrIncomplete) {
			err = c.readMore()
			if err != nil {
				return err
			}

			continue
		}

		if err != nil {
			return err
		}

		c.consumeInput(consumed)
		return nil
	}
}

func (c *Client) replyError() error {
	text := ""
	if len(c.reply.Lines) > 0 {
		text = string(c.reply.Lines[len(c.reply.Lines)-1].Text)
	} else {
		text = string(c.reply.Text)
	}

	return &ReplyError{Code: c.reply.Code, Text: text}
}

func (c *Client) expect2xx() error {
	if c.reply.Code/100 != 2 {
		return c.replyError()
	}

	return nil
}

func (c *Client) encodeData(src []byte, final bool) error {
	pos := 0
	for {
		consumed, written, done, err := c.enc.EncodeData(c.dataOut[:], src[pos:], final)
		if written > 0 {
			if wErr := c.writeAll(c.dataOut[:written]); wErr != nil {
				return wErr
			}
		}

		pos += consumed
		if err != nil {
			if errors.Is(err, ErrBufferTooSmall) {
				if consumed == 0 && written == 0 {
					return err
				}

				continue
			}

			return err
		}

		if final {
			if done {
				return nil
			}

			continue
		}

		if pos == len(src) {
			return nil
		}
	}
}

func (*Client) hasNonASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}

	return false
}

func (*Client) hasNonASCIIBytes(b []byte) bool {
	for _, x := range b {
		if x >= 0x80 {
			return true
		}
	}

	return false
}

func (c *Client) envelopeNeedsSMTPUTF8(from string, recipients []string) bool {
	if c.hasNonASCIIString(from) {
		return true
	}

	return slices.ContainsFunc(recipients, c.hasNonASCIIString)
}

func (c *Client) messageNeedsSMTPUTF8(msg *Message) bool {
	if c.hasNonASCIIString(msg.From) || c.hasNonASCIIString(msg.Subject) {
		return true
	}

	if slices.ContainsFunc(msg.Recipients, c.hasNonASCIIString) {
		return true
	}

	for i := range msg.Headers {
		if c.hasNonASCIIString(msg.Headers[i].Value) {
			return true
		}
	}

	return false
}

func (c *Client) sendBDATChunk(data []byte, last bool) error {
	arg := strconv.Itoa(len(data))
	if last {
		arg += " LAST"
	}

	cmd := CommandLine{Verb: CommandBDAT, Argument: []byte(arg)}
	n, err := c.enc.EncodeCommandLine(c.out[:], &cmd)
	if err != nil {
		return err
	}

	if err = c.writeAll(c.out[:n]); err != nil {
		c.closeConn()
		return err
	}

	if len(data) > 0 {
		if err = c.writeAll(data); err != nil {
			c.closeConn()
			return err
		}
	}

	if err = c.readReplyPacket(); err != nil {
		c.closeConn()
		return err
	}

	if err = c.expect2xx(); err != nil {
		if replyErr, ok := errors.AsType[*ReplyError](err); ok && replyErr.Code == 421 {
			c.closeConn()
		}

		return err
	}

	return nil
}

func (c *Client) sendBDATStream(r io.Reader) error {
	if r == nil {
		return c.sendBDATChunk(nil, true)
	}

	for {
		n, err := r.Read(c.dataIn[:])
		if n > 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}

			last := errors.Is(err, io.EOF)
			if sendErr := c.sendBDATChunk(c.dataIn[:n], last); sendErr != nil {
				return sendErr
			}

			if last {
				return nil
			}

			continue
		}

		if err != nil {
			if errors.Is(err, io.EOF) {
				return c.sendBDATChunk(nil, true)
			}

			return err
		}
	}
}

func (c *Client) sendAuthResponse(response []byte) error {
	encoded := base64.StdEncoding.EncodeToString(response)
	line := make([]byte, len(encoded)+2)
	copy(line, encoded)
	line[len(encoded)] = '\r'
	line[len(encoded)+1] = '\n'
	return c.writeAll(line)
}

func (c *Client) performAuthPlain(username, password string) error {
	payload := make([]byte, 0, len(username)+len(password)+2)
	payload = append(payload, 0)
	payload = append(payload, username...)
	payload = append(payload, 0)
	payload = append(payload, password...)

	encoded := base64.StdEncoding.EncodeToString(payload)
	cmd := CommandLine{Verb: CommandAUTH, Argument: []byte("PLAIN " + encoded)}
	healthy, err := c.execute(&cmd)
	if err != nil {
		if !healthy {
			c.closeConn()
		}

		return err
	}

	if c.reply.Code == 235 {
		return nil
	}

	if c.reply.Code != 334 {
		return c.replyError()
	}

	if err = c.sendAuthResponse(payload); err != nil {
		c.closeConn()
		return err
	}

	if err = c.readReplyPacket(); err != nil {
		c.closeConn()
		return err
	}

	if c.reply.Code == 235 {
		return nil
	}

	return c.replyError()
}

func (c *Client) performAuthLogin(username, password string) error {
	cmd := CommandLine{Verb: CommandAUTH, Argument: []byte("LOGIN")}
	healthy, err := c.execute(&cmd)
	if err != nil {
		if !healthy {
			c.closeConn()
		}

		return err
	}

	if c.reply.Code == 235 {
		return nil
	}

	if c.reply.Code != 334 {
		return c.replyError()
	}

	if err = c.sendAuthResponse([]byte(username)); err != nil {
		c.closeConn()
		return err
	}

	if err = c.readReplyPacket(); err != nil {
		c.closeConn()
		return err
	}

	if c.reply.Code == 235 {
		return nil
	}

	if c.reply.Code != 334 {
		return c.replyError()
	}

	if err = c.sendAuthResponse([]byte(password)); err != nil {
		c.closeConn()
		return err
	}

	if err = c.readReplyPacket(); err != nil {
		c.closeConn()
		return err
	}

	if c.reply.Code != 235 {
		return c.replyError()
	}

	return nil
}

func (c *Client) appendMessageString(buf []byte, s string) ([]byte, error) {
	for s != "" {
		if len(buf) == len(c.dataIn) {
			if err := c.encodeData(buf, false); err != nil {
				return buf, err
			}

			buf = c.dataIn[:0]
		}

		space := len(c.dataIn) - len(buf)
		n := min(len(s), space)

		buf = append(buf, s[:n]...)
		s = s[n:]
	}

	return buf, nil
}

func (c *Client) appendMessageBytes(buf, data []byte) ([]byte, error) {
	for len(data) > 0 {
		if len(buf) == len(c.dataIn) {
			if err := c.encodeData(buf, false); err != nil {
				return buf, err
			}

			buf = c.dataIn[:0]
		}

		space := len(c.dataIn) - len(buf)
		n := min(len(data), space)

		buf = append(buf, data[:n]...)
		data = data[n:]
	}

	return buf, nil
}

func (c *Client) appendMessageBody(buf, body []byte) ([]byte, error) {
	for pos := 0; pos < len(body); {
		lineEnd, next := c.enc.nextBodyLine(body, pos)

		var err error
		buf, err = c.appendMessageBytes(buf, body[pos:lineEnd])
		if err != nil {
			return buf, err
		}

		buf, err = c.appendMessageString(buf, "\r\n")
		if err != nil {
			return buf, err
		}

		pos = next
	}

	return buf, nil
}

// Close closes the underlying connection. It is safe to call after Quit or
// more than once.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}

	err := c.conn.Close()
	c.conn = nil
	return err
}

// LastReply returns the last decoded reply. Its slices alias internal buffers
// and are valid only until the next operation that reads a reply.
func (c *Client) LastReply() *Reply {
	return &c.reply
}

// ReadReply reads and decodes the next reply without checking its code.
func (c *Client) ReadReply() error {
	return c.readReplyPacket()
}

// ReadGreeting reads the server greeting and requires reply code 220.
func (c *Client) ReadGreeting() error {
	if err := c.readReplyPacket(); err != nil {
		return err
	}

	if c.reply.Code != 220 {
		return c.replyError()
	}

	return nil
}

// Exec encodes and sends cmd, then reads one reply without checking its code.
// The caller can inspect LastReply.
func (c *Client) Exec(cmd *CommandLine) error {
	if cmd == nil {
		return ErrInvalidArgument
	}

	_, err := c.execute(cmd)
	return err
}

// Pipeline encodes and sends all commands in one batch, then reads one reply
// per command and returns their reply codes. It does not check success codes;
// callers inspect the returned codes. On encode error nothing is written; on a
// transport or reply-decoding error the connection is closed.
func (c *Client) Pipeline(commands ...*CommandLine) ([]int, error) {
	if c.conn == nil {
		return nil, ErrInvalidArgument
	}

	if len(commands) == 0 {
		return nil, nil
	}

	batch := make([]CommandLine, len(commands))
	for i, cmd := range commands {
		if cmd == nil {
			return nil, ErrInvalidArgument
		}

		batch[i] = *cmd
	}

	if err := c.writePipelined(batch); err != nil {
		return nil, err
	}

	codes := make([]int, len(commands))
	for i := range codes {
		if err := c.readReplyPacket(); err != nil {
			c.closeConn()
			return nil, err
		}

		codes[i] = c.reply.Code
	}

	return codes, nil
}

// Supports reports whether the last successful EHLO reply advertised keyword
// (case-insensitive).
func (c *Client) Supports(keyword string) bool {
	for i := range c.capabilities {
		if strings.EqualFold(c.capabilities[i].Keyword, keyword) {
			return true
		}
	}

	return false
}

// Capabilities returns a copy of the ESMTP capabilities advertised by the last
// successful EHLO reply, in reply order. Duplicate keywords keep the first
// occurrence. The returned slice is safe to modify by the caller.
func (c *Client) Capabilities() []Capability {
	if len(c.capabilities) == 0 {
		return nil
	}

	out := make([]Capability, len(c.capabilities))
	copy(out, c.capabilities)
	return out
}

// Ehlo sends EHLO and requires a 2xx reply. An empty domain uses LocalName.
// On success, extension capabilities from the reply are parsed and copied;
// on any attempt the previous capabilities are cleared first.
func (c *Client) Ehlo(domain string) error {
	if domain == "" {
		domain = c.localName
	}

	c.capabilities = nil

	cmd := CommandLine{Verb: CommandEHLO, Argument: []byte(domain)}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	if err := c.expect2xx(); err != nil {
		return err
	}

	for i := 1; i < len(c.reply.Lines); i++ {
		text := strings.TrimSpace(string(c.reply.Lines[i].Text))
		if text == "" {
			continue
		}

		keyword := text
		params := ""
		if idx := strings.IndexAny(text, " \t"); idx >= 0 {
			keyword = text[:idx]
			params = strings.TrimSpace(text[idx+1:])
		}

		if keyword == "" {
			continue
		}

		keyword = strings.ToUpper(keyword)
		if c.Supports(keyword) {
			continue
		}

		c.capabilities = append(c.capabilities, Capability{
			Keyword: keyword,
			Params:  params,
		})
	}

	return nil
}

// StartTLS sends STARTTLS, requires a 220 reply, and performs a TLS handshake
// using config. STARTTLS must have been advertised in the latest successful
// EHLO reply; otherwise ErrStartTLSUnavailable is returned. On success the
// previous EHLO capabilities are cleared; call Ehlo again after StartTLS.
func (c *Client) StartTLS(config *tls.Config) error {
	if config == nil || c.conn == nil {
		return ErrInvalidArgument
	}

	if !c.Supports("STARTTLS") {
		return ErrStartTLSUnavailable
	}

	cmd := CommandLine{Verb: CommandSTARTTLS}
	healthy, err := c.execute(&cmd)
	if err != nil {
		if !healthy {
			c.closeConn()
		}

		return err
	}

	if c.reply.Code != 220 {
		err = c.replyError()
		if c.reply.Code == 421 {
			c.closeConn()
		}

		return err
	}

	c.inStart = 0
	c.inEnd = 0
	c.readErr = nil

	tlsConn := tls.Client(c.conn, config)
	if err = tlsConn.SetDeadline(time.Now().Add(c.timeout)); err != nil {
		c.closeConn()
		return err
	}

	if err = tlsConn.HandshakeContext(context.Background()); err != nil {
		c.closeConn()
		return err
	}

	if err = tlsConn.SetDeadline(time.Time{}); err != nil {
		c.closeConn()
		return err
	}

	c.conn = tlsConn
	c.capabilities = nil
	return nil
}

// Helo sends HELO and requires a 2xx reply. An empty domain uses LocalName.
// It clears any previously parsed EHLO capabilities.
func (c *Client) Helo(domain string) error {
	if domain == "" {
		domain = c.localName
	}

	c.capabilities = nil

	cmd := CommandLine{Verb: CommandHELO, Argument: []byte(domain)}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// MailFrom sends MAIL FROM and requires a 2xx reply. An empty from encodes the
// null reverse path.
func (c *Client) MailFrom(from string, params []Parameter) error {
	_, err := c.executeMailFrom(from, params)
	return err
}

// RcptTo sends RCPT TO and requires a 2xx reply.
func (c *Client) RcptTo(to string, params []Parameter) error {
	_, err := c.executeRcptTo(to, params)
	return err
}

// Auth authenticates with the given SASL mechanism ("PLAIN" or "LOGIN",
// case-insensitive) and credentials. Unsupported mechanisms return
// ErrUnsupported.
func (c *Client) Auth(mechanism, username, password string) error {
	switch strings.ToUpper(mechanism) {
	case "PLAIN":
		return c.performAuthPlain(username, password)
	case "LOGIN":
		return c.performAuthLogin(username, password)
	default:
		return ErrUnsupported
	}
}

// AuthPlain performs AUTH PLAIN with the supplied credentials.
func (c *Client) AuthPlain(username, password string) error {
	return c.performAuthPlain(username, password)
}

// AuthLogin performs AUTH LOGIN with the supplied credentials, handling the
// username and password 334 challenges.
func (c *Client) AuthLogin(username, password string) error {
	return c.performAuthLogin(username, password)
}

// Noop sends NOOP and requires a 2xx reply.
func (c *Client) Noop() error {
	cmd := CommandLine{Verb: CommandNOOP}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// Rset sends RSET and requires a 2xx reply. It clears previously parsed EHLO
// capabilities.
func (c *Client) Rset() error {
	c.capabilities = nil

	cmd := CommandLine{Verb: CommandRSET}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// Data sends DATA, requires a 354 reply, streams r as canonical CRLF message
// content, and requires a 2xx final reply. The reader content must use CRLF
// line endings; a nil reader sends an empty message.
func (c *Client) Data(r io.Reader) error {
	started, healthy, err := c.sendData(r)
	if err == nil || started {
		return err
	}

	if !healthy {
		c.closeConn()
	}

	return err
}

func (c *Client) sendData(r io.Reader) (started, healthy bool, err error) {
	cmd := CommandLine{Verb: CommandDATA}
	healthy, err = c.execute(&cmd)
	if err != nil {
		return false, healthy, err
	}

	if c.reply.Code != 354 {
		return false, true, c.replyError()
	}

	if err := c.sendDataBody(r); err != nil {
		return true, false, err
	}

	return true, true, nil
}

func (c *Client) abortData(err error) error {
	c.closeConn()
	return err
}

func (c *Client) completeData() error {
	if err := c.encodeData(nil, true); err != nil {
		return c.abortData(err)
	}

	if err := c.readReplyPacket(); err != nil {
		c.closeConn()
		return fmt.Errorf("%w: %w", ErrDeliveryUnknown, err)
	}

	if err := c.expect2xx(); err != nil {
		if replyErr, ok := errors.AsType[*ReplyError](err); ok && replyErr.Code == 421 {
			c.closeConn()
		}

		return err
	}

	return nil
}

func (c *Client) sendDataBody(r io.Reader) error {
	c.enc.Reset()
	if r != nil {
		for {
			n, rErr := r.Read(c.dataIn[:])
			if n > 0 {
				if err := c.encodeData(c.dataIn[:n], false); err != nil {
					return c.abortData(err)
				}
			}

			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					break
				}

				return c.abortData(rErr)
			}
		}
	}

	return c.completeData()
}

// DataBDAT streams r using BDAT chunks (CHUNKING) after MAIL/RCPT and finalizes
// with a LAST chunk. It requires CHUNKING to be advertised by the server.
func (c *Client) DataBDAT(r io.Reader) error {
	if c.conn == nil {
		return ErrInvalidArgument
	}

	if !c.Supports("CHUNKING") {
		return ErrUnsupported
	}

	return c.sendBDATStream(r)
}

// SendBDAT performs MAIL FROM, one RCPT TO per recipient, and streams r using
// BDAT chunks (CHUNKING). It requires CHUNKING to be advertised by the server
// and recovers pre/failed-chunk transaction errors with RSET like Send.
func (c *Client) SendBDAT(from string, recipients []string, r io.Reader) error {
	if c.conn == nil || len(recipients) == 0 {
		return ErrInvalidArgument
	}

	if !c.Supports("CHUNKING") {
		return ErrUnsupported
	}

	var params []Parameter
	if c.envelopeNeedsSMTPUTF8(from, recipients) {
		if !c.Supports("SMTPUTF8") {
			return ErrUnsupported
		}

		params = append(params, Parameter{Key: []byte("SMTPUTF8")})
	}

	healthy, err := c.executeMailFrom(from, params)
	if err != nil {
		return c.recoverTransaction(err, healthy)
	}

	for _, recipient := range recipients {
		healthy, err = c.executeRcptTo(recipient, nil)
		if err != nil {
			return c.recoverTransaction(err, healthy)
		}
	}

	if err = c.sendBDATStream(r); err != nil {
		return c.recoverTransaction(err, c.conn != nil)
	}

	return nil
}

// Send performs MAIL FROM, one RCPT TO per recipient, and DATA using r. The
// caller must already have performed greeting and EHLO/HELO. If the transaction
// fails before DATA content starts, Send attempts RSET, preserves the original
// error, and closes the connection if the session cannot be recovered.
func (c *Client) Send(from string, recipients []string, r io.Reader) error {
	if len(recipients) == 0 {
		return ErrInvalidArgument
	}

	var params []Parameter
	if c.envelopeNeedsSMTPUTF8(from, recipients) {
		if !c.Supports("SMTPUTF8") {
			return ErrUnsupported
		}

		if c.Supports("8BITMIME") {
			params = append(params, Parameter{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true})
		}

		params = append(params, Parameter{Key: []byte("SMTPUTF8")})
	}

	healthy, err := c.executeMailFrom(from, params)
	if err != nil {
		return c.recoverTransaction(err, healthy)
	}

	for _, recipient := range recipients {
		healthy, err = c.executeRcptTo(recipient, nil)
		if err != nil {
			return c.recoverTransaction(err, healthy)
		}
	}

	started, healthy, err := c.sendData(r)
	if err == nil {
		return nil
	}

	if started {
		return err
	}

	return c.recoverTransaction(err, healthy)
}

// SendPipelined performs a pipelined MAIL FROM, all RCPT TO commands, and DATA
// in one batch (RFC 2920), then streams r as DATA content after receiving 354.
// It requires the server to advertise PIPELINING and behaves like Send on
// pre-DATA transaction errors. If any RCPT is rejected while another recipient
// was accepted, the server enters DATA and the connection is closed to abort
// the transaction safely; callers needing partial delivery should use MAIL/RCPT
// methods directly.
func (c *Client) SendPipelined(from string, recipients []string, r io.Reader) error {
	if c.conn == nil || len(recipients) == 0 {
		return ErrInvalidArgument
	}

	if !c.Supports("PIPELINING") {
		return ErrUnsupported
	}

	var params []Parameter
	if c.envelopeNeedsSMTPUTF8(from, recipients) {
		if !c.Supports("SMTPUTF8") {
			return ErrUnsupported
		}

		if c.Supports("8BITMIME") {
			params = append(params, Parameter{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true})
		}

		params = append(params, Parameter{Key: []byte("SMTPUTF8")})
	}

	commands := make([]CommandLine, 0, len(recipients)+2)
	commands = append(commands, CommandLine{Verb: CommandMAIL, Path: []byte(from), Params: params})
	for _, recipient := range recipients {
		commands = append(commands, CommandLine{Verb: CommandRCPT, Path: []byte(recipient)})
	}

	commands = append(commands, CommandLine{Verb: CommandDATA})

	if err := c.writePipelined(commands); err != nil {
		return err
	}

	var firstErr error
	for i := range commands {
		if err := c.readReplyPacket(); err != nil {
			c.closeConn()
			return err
		}

		code := c.reply.Code
		if code == 421 {
			c.closeConn()
			if firstErr != nil {
				return firstErr
			}

			return c.replyError()
		}

		if i < len(commands)-1 {
			if code/100 != 2 && firstErr == nil {
				firstErr = c.replyError()
			}

			continue
		}

		if firstErr != nil {
			if code == 354 {
				c.closeConn()
				return firstErr
			}

			return c.recoverTransaction(firstErr, true)
		}

		if code != 354 {
			return c.recoverTransaction(c.replyError(), true)
		}

		return c.sendDataBody(r)
	}

	return nil
}

// SendMessage performs MAIL FROM, one RCPT TO per recipient, and streams the
// message content produced by Message without allocating a full message buffer.
// The caller must already have performed greeting and EHLO/HELO.
func (c *Client) SendMessage(msg *Message) error {
	if msg == nil || len(msg.Recipients) == 0 {
		return ErrInvalidArgument
	}

	if err := c.enc.ValidateMessage(msg); err != nil {
		return err
	}

	needsUTF8 := c.messageNeedsSMTPUTF8(msg)
	needs8Bit := needsUTF8 || c.hasNonASCIIBytes(msg.Body)
	if needsUTF8 && !c.Supports("SMTPUTF8") {
		return ErrUnsupported
	}

	if needs8Bit && !c.Supports("8BITMIME") {
		return ErrUnsupported
	}

	var params []Parameter
	if needs8Bit {
		params = append(params, Parameter{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true})
	}

	if needsUTF8 {
		params = append(params, Parameter{Key: []byte("SMTPUTF8")})
	}

	healthy, err := c.executeMailFrom(msg.From, params)
	if err != nil {
		return c.recoverTransaction(err, healthy)
	}

	for _, recipient := range msg.Recipients {
		healthy, err = c.executeRcptTo(recipient, nil)
		if err != nil {
			return c.recoverTransaction(err, healthy)
		}
	}

	cmd := CommandLine{Verb: CommandDATA}
	healthy, err = c.execute(&cmd)
	if err != nil {
		return c.recoverTransaction(err, healthy)
	}

	if c.reply.Code != 354 {
		return c.recoverTransaction(c.replyError(), true)
	}

	return c.sendMessageData(msg)
}

func (c *Client) sendMessageData(msg *Message) error {
	c.enc.Reset()
	if err := c.writeMessageContent(msg); err != nil {
		return c.abortData(err)
	}

	return c.completeData()
}

func (c *Client) writeMessageContent(msg *Message) error {
	buf := c.dataIn[:0]
	var err error
	if msg.From != "" {
		buf, err = c.appendMessageString(buf, "From: ")
		if err != nil {
			return err
		}

		buf, err = c.appendMessageString(buf, msg.From)
		if err != nil {
			return err
		}

		buf, err = c.appendMessageString(buf, "\r\n")
		if err != nil {
			return err
		}
	}

	if len(msg.Recipients) > 0 {
		buf, err = c.appendMessageString(buf, "To: ")
		if err != nil {
			return err
		}

		for i, recipient := range msg.Recipients {
			if i > 0 {
				buf, err = c.appendMessageString(buf, ", ")
				if err != nil {
					return err
				}
			}

			buf, err = c.appendMessageString(buf, recipient)
			if err != nil {
				return err
			}
		}

		buf, err = c.appendMessageString(buf, "\r\n")
		if err != nil {
			return err
		}
	}

	if msg.Subject != "" {
		buf, err = c.appendMessageString(buf, "Subject: ")
		if err != nil {
			return err
		}

		buf, err = c.appendMessageString(buf, msg.Subject)
		if err != nil {
			return err
		}

		buf, err = c.appendMessageString(buf, "\r\n")
		if err != nil {
			return err
		}
	}

	for i := range msg.Headers {
		h := &msg.Headers[i]
		buf, err = c.appendMessageString(buf, h.Name)
		if err != nil {
			return err
		}

		buf, err = c.appendMessageString(buf, ": ")
		if err != nil {
			return err
		}

		buf, err = c.appendMessageString(buf, h.Value)
		if err != nil {
			return err
		}

		buf, err = c.appendMessageString(buf, "\r\n")
		if err != nil {
			return err
		}
	}

	buf, err = c.appendMessageString(buf, "\r\n")
	if err != nil {
		return err
	}

	buf, err = c.appendMessageBody(buf, msg.Body)
	if err != nil {
		return err
	}

	if len(buf) > 0 {
		if encodeErr := c.encodeData(buf, false); encodeErr != nil {
			return encodeErr
		}
	}

	return nil
}

// Quit sends QUIT, requires reply code 221, and does not close the connection.
func (c *Client) Quit() error {
	cmd := CommandLine{Verb: CommandQUIT}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	if c.reply.Code != 221 {
		return c.replyError()
	}

	return nil
}
