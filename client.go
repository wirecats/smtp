package smtp

import (
	"errors"
	"io"
	"net"
	"time"
)

const defaultClientTimeout = 30 * time.Second

// ClientConfig configures a Client. The zero value uses LocalName "localhost"
// and a 30-second per-operation deadline.
type ClientConfig struct {
	// LocalName is the domain sent in EHLO or HELO when the method receives an
	// empty domain. Defaults to "localhost".
	LocalName string

	// Timeout is applied as a network deadline before each read and write.
	// Values <= 0 use the default 30 seconds.
	Timeout time.Duration
}

// Client is a lightweight SMTP client session over a caller-supplied net.Conn.
// It uses the zero-allocation command, reply, and DATA codecs and keeps all
// per-session buffers internally for reuse. A Client is not safe for concurrent
// use. Call Close when done.
//
// Reply text and other views returned by LastReply alias internal buffers and
// remain valid only until the next client operation that reads a reply.
type Client struct {
	conn      net.Conn
	timeout   time.Duration
	localName string

	in      []byte
	readBuf [4096]byte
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

	return &Client{
		conn:      conn,
		timeout:   c.Timeout,
		localName: c.LocalName,
		in:        make([]byte, 0, 4096),
	}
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

	n, err := c.conn.Read(c.readBuf[:])
	if n > 0 {
		c.in = append(c.in, c.readBuf[:n]...)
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

func (c *Client) readReplyPacket() error {
	for {
		consumed, err := c.dec.DecodeReply(c.in, &c.reply, c.lines[:])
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

		c.in = c.in[consumed:]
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

// Close closes the underlying connection. It is safe to call after Quit.
func (c *Client) Close() error {
	if c.conn == nil {
		return nil
	}

	return c.conn.Close()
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
func (c *Client) Exec(cmd *Command) error {
	if cmd == nil {
		return ErrInvalidArgument
	}

	n, err := c.enc.EncodeCommand(c.out[:], cmd)
	if err != nil {
		return err
	}

	err = c.writeAll(c.out[:n])
	if err != nil {
		return err
	}

	return c.readReplyPacket()
}

// Ehlo sends EHLO and requires a 2xx reply. An empty domain uses LocalName.
func (c *Client) Ehlo(domain string) error {
	if domain == "" {
		domain = c.localName
	}

	cmd := Command{Command: EHLO[:], Argument: []byte(domain)}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// Helo sends HELO and requires a 2xx reply. An empty domain uses LocalName.
func (c *Client) Helo(domain string) error {
	if domain == "" {
		domain = c.localName
	}

	cmd := Command{Command: HELO[:], Argument: []byte(domain)}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// MailFrom sends MAIL FROM and requires a 2xx reply. An empty from encodes the
// null reverse path.
func (c *Client) MailFrom(from string, params []Parameter) error {
	cmd := Command{Command: MAIL[:], Path: []byte(from), Params: params}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// RcptTo sends RCPT TO and requires a 2xx reply.
func (c *Client) RcptTo(to string, params []Parameter) error {
	cmd := Command{Command: RCPT[:], Path: []byte(to), Params: params}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// Noop sends NOOP and requires a 2xx reply.
func (c *Client) Noop() error {
	cmd := Command{Command: NOOP[:]}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// Rset sends RSET and requires a 2xx reply.
func (c *Client) Rset() error {
	cmd := Command{Command: RSET[:]}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	return c.expect2xx()
}

// Data sends DATA, requires a 354 reply, streams r as canonical CRLF message
// content, and requires a 2xx final reply. The reader content must use CRLF
// line endings; a nil reader sends an empty message.
func (c *Client) Data(r io.Reader) error {
	cmd := Command{Command: DATA[:]}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	if c.reply.Code != 354 {
		return c.replyError()
	}

	c.enc.Reset()
	if r != nil {
		for {
			n, rErr := r.Read(c.dataIn[:])
			if n > 0 {
				if err := c.encodeData(c.dataIn[:n], false); err != nil {
					return err
				}
			}

			if rErr != nil {
				if errors.Is(rErr, io.EOF) {
					break
				}

				return rErr
			}
		}
	}

	if err := c.encodeData(nil, true); err != nil {
		return err
	}

	if err := c.readReplyPacket(); err != nil {
		return err
	}

	return c.expect2xx()
}

// Send performs MAIL FROM, one RCPT TO per recipient, and DATA using r. The
// caller must already have performed greeting and EHLO/HELO.
func (c *Client) Send(from string, recipients []string, r io.Reader) error {
	if len(recipients) == 0 {
		return ErrInvalidArgument
	}

	if err := c.MailFrom(from, nil); err != nil {
		return err
	}

	for _, recipient := range recipients {
		if err := c.RcptTo(recipient, nil); err != nil {
			return err
		}
	}

	return c.Data(r)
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

	err := c.MailFrom(msg.From, nil)
	if err != nil {
		return err
	}

	for _, recipient := range msg.Recipients {
		err = c.RcptTo(recipient, nil)
		if err != nil {
			return err
		}
	}

	cmd := Command{Command: DATA[:]}
	err = c.Exec(&cmd)
	if err != nil {
		return err
	}

	if c.reply.Code != 354 {
		return c.replyError()
	}

	c.enc.Reset()
	buf := c.dataIn[:0]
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

	bodyWrote := false
	endsCRLF := false
	for i := 0; i < len(msg.Body); i++ {
		b := msg.Body[i]
		if b == '\r' || b == '\n' {
			if b == '\r' && i+1 < len(msg.Body) && msg.Body[i+1] == '\n' {
				i++
			}

			buf, err = c.appendMessageString(buf, "\r\n")
			bodyWrote = true
			endsCRLF = true
		} else {
			buf, err = c.appendMessageBytes(buf, msg.Body[i:i+1])
			bodyWrote = true
			endsCRLF = false
		}

		if err != nil {
			return err
		}
	}

	if bodyWrote && !endsCRLF {
		buf, err = c.appendMessageString(buf, "\r\n")
		if err != nil {
			return err
		}
	}

	if len(buf) > 0 {
		err = c.encodeData(buf, false)
		if err != nil {
			return err
		}
	}

	err = c.encodeData(nil, true)
	if err != nil {
		return err
	}

	err = c.readReplyPacket()
	if err != nil {
		return err
	}

	return c.expect2xx()
}

// Quit sends QUIT, requires reply code 221, and does not close the connection.
func (c *Client) Quit() error {
	cmd := Command{Command: QUIT[:]}
	if err := c.Exec(&cmd); err != nil {
		return err
	}

	if c.reply.Code != 221 {
		return c.replyError()
	}

	return nil
}
