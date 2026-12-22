package smtp_test

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wirecats/smtp"
)

type testSession struct {
	conn        net.Conn
	timeout     time.Duration
	done        chan error
	in          []byte
	readBuf     [4096]byte
	readErr     error
	out         []byte
	cmd         smtp.CommandLine
	params      []smtp.Parameter
	reply       smtp.Reply
	replyLines  []smtp.ReplyLine
	dataDec     smtp.Decoder
	dataDst     []byte
	greeted     bool
	haveMail    bool
	recipients  int
	inData      bool
	messageSize int
}

type testClient struct {
	conn   net.Conn
	buf    []byte
	read   [4096]byte
	params []smtp.Parameter
	reply  smtp.Reply
	lines  []smtp.ReplyLine
	enc    smtp.Encoder
	out    []byte
}

func newTestSession(conn net.Conn, timeout time.Duration) *testSession {
	return &testSession{
		conn:       conn,
		timeout:    timeout,
		done:       make(chan error, 1),
		params:     make([]smtp.Parameter, 8),
		replyLines: make([]smtp.ReplyLine, 8),
		dataDst:    make([]byte, 8192),
		out:        make([]byte, 1024),
	}
}

func newTestClient(conn net.Conn) *testClient {
	return &testClient{
		conn:   conn,
		params: make([]smtp.Parameter, 8),
		lines:  make([]smtp.ReplyLine, 16),
		out:    make([]byte, 1024),
	}
}

func (s *testSession) writeAll(data []byte) error {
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

func (s *testSession) sendSimple(code int, text string) error {
	s.reply = smtp.Reply{}
	s.reply.Code = code
	s.reply.Text = []byte(text)
	n, err := testEncoder.EncodeReply(s.out, &s.reply)
	if err != nil {
		return err
	}

	return s.writeAll(s.out[:n])
}

func (s *testSession) sendCapabilities() error {
	s.reply = smtp.Reply{}
	s.reply.Code = 250
	s.reply.Lines = s.replyLines[:2]
	s.reply.Lines[0] = smtp.ReplyLine{Text: []byte("test.example")}
	s.reply.Lines[1] = smtp.ReplyLine{Text: []byte("SIZE 1048576")}
	n, err := testEncoder.EncodeReply(s.out, &s.reply)
	if err != nil {
		return err
	}

	return s.writeAll(s.out[:n])
}

func (s *testSession) readMore() error {
	if s.readErr != nil {
		return s.readErr
	}

	if err := s.conn.SetReadDeadline(time.Now().Add(s.timeout)); err != nil {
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

func (s *testSession) resetTransaction() {
	s.haveMail = false
	s.recipients = 0
	s.messageSize = 0
}

func (s *testSession) offerData() error {
	s.inData = true
	s.dataDec.Reset()
	s.messageSize = 0
	return s.sendSimple(354, "Start mail input; end with <CRLF>.<CRLF>")
}

func (s *testSession) finishData() error {
	s.inData = false
	s.dataDec.Reset()
	s.resetTransaction()
	return s.sendSimple(250, "2.0.0 Message accepted")
}

func (s *testSession) handleData() error {
	for len(s.in) > 0 {
		consumed, written, done, err := s.dataDec.DecodeData(s.dataDst, s.in)
		s.in = s.in[consumed:]
		s.messageSize += written
		if errors.Is(err, smtp.ErrBufferTooSmall) {
			continue
		}

		if err != nil {
			return s.sendSimple(550, "5.5.0 Invalid DATA")
		}

		if done {
			if s.messageSize > 1048576 {
				return s.sendSimple(552, "5.3.4 Message too big")
			}

			return s.finishData()
		}
	}

	if len(s.in) == 0 {
		return s.readMore()
	}

	return nil
}

func (s *testSession) serve() error {
	var err error
	err = s.sendSimple(220, "test.example ESMTP ready")
	if err != nil {
		return err
	}

	for {
		if s.inData {
			err = s.handleData()
			if err != nil {
				return err
			}

			continue
		}

		if len(s.in) == 0 {
			err = s.readMore()
			if err != nil {
				return err
			}

			continue
		}

		var consumed int
		consumed, err = testDecoder.DecodeCommandLine(s.in, &s.cmd, s.params)
		if errors.Is(err, smtp.ErrIncomplete) {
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

		switch strings.ToUpper(string(s.cmd.Verb)) {
		case "EHLO":
			s.greeted = true
			s.resetTransaction()
			err = s.sendCapabilities()
			if err != nil {
				return err
			}

		case "HELO":
			s.greeted = true
			s.resetTransaction()
			err = s.sendSimple(250, "test.example")
			if err != nil {
				return err
			}

		case "MAIL":
			if !s.greeted || s.haveMail {
				err = s.sendSimple(503, "5.5.1 Bad sequence")
				if err != nil {
					return err
				}

				continue
			}

			s.haveMail = true
			s.recipients = 0
			err = s.sendSimple(250, "2.1.0 Sender OK")
			if err != nil {
				return err
			}

		case "RCPT":
			if !s.haveMail {
				err = s.sendSimple(503, "5.5.1 Need MAIL first")
				if err != nil {
					return err
				}

				continue
			}

			if s.recipients >= 100 {
				err = s.sendSimple(452, "4.5.3 Too many recipients")
				if err != nil {
					return err
				}

				continue
			}

			s.recipients++
			err = s.sendSimple(250, "2.1.5 Recipient OK")
			if err != nil {
				return err
			}

		case "DATA":
			if !s.haveMail || s.recipients == 0 {
				err = s.sendSimple(503, "5.5.1 Need RCPT first")
				if err != nil {
					return err
				}

				continue
			}

			err = s.offerData()
			if err != nil {
				return err
			}

		case "RSET":
			s.resetTransaction()
			err = s.sendSimple(250, "2.0.0 Reset")
			if err != nil {
				return err
			}

		case "NOOP":
			err = s.sendSimple(250, "2.0.0 OK")
			if err != nil {
				return err
			}

		case "VRFY":
			err = s.sendSimple(252, "2.0.0 Cannot VRFY user")
			if err != nil {
				return err
			}

		case "EXPN":
			err = s.sendSimple(502, "5.5.1 EXPN not implemented")
			if err != nil {
				return err
			}

		case "HELP":
			err = s.sendSimple(214, "2.0.0 Commands: EHLO HELO MAIL RCPT DATA RSET NOOP VRFY EXPN HELP QUIT")
			if err != nil {
				return err
			}

		case "QUIT":
			err = s.sendSimple(221, "2.0.0 Bye")
			if err != nil {
				return err
			}

			return nil

		case "STARTTLS", "AUTH", "BDAT":
			err = s.sendSimple(502, "5.5.1 Command not implemented")
			if err != nil {
				return err
			}

		default:
			err = s.sendSimple(502, "5.5.1 Command not implemented")
			if err != nil {
				return err
			}
		}
	}
}

func (s *testSession) run() {
	s.done <- s.serve()
}

func (c *testClient) writeAll(data []byte) error {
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

func (c *testClient) readReply() error {
	for {
		consumed, err := testDecoder.DecodeReply(c.buf, &c.reply, c.lines)
		if errors.Is(err, smtp.ErrIncomplete) {
			n, rErr := c.conn.Read(c.read[:])
			if n > 0 {
				c.buf = append(c.buf, c.read[:n]...)
			}

			if rErr != nil {
				return rErr
			}

			continue
		}

		if err != nil {
			return err
		}

		c.buf = c.buf[consumed:]
		return nil
	}
}

func (c *testClient) sendCommand(cmd *smtp.CommandLine) error {
	n, err := testEncoder.EncodeCommandLine(c.out, cmd)
	if err != nil {
		return err
	}

	return c.writeAll(c.out[:n])
}

func (c *testClient) sendCommandAndRead(cmd *smtp.CommandLine) error {
	if err := c.sendCommand(cmd); err != nil {
		return err
	}

	return c.readReply()
}

func (c *testClient) sendData(msg []byte) error {
	c.enc.Reset()
	for pos := 0; pos < len(msg); {
		end := min(pos+3, len(msg))

		consumed, written, _, err := c.enc.EncodeData(c.out, msg[pos:end], false)
		if err != nil {
			return err
		}

		pos += consumed
		err = c.writeAll(c.out[:written])
		if err != nil {
			return err
		}
	}

	_, written, _, err := c.enc.EncodeData(c.out, nil, true)
	if err != nil {
		return err
	}

	return c.writeAll(c.out[:written])
}

func (c *testClient) writeFragmented(data []byte, chunk int, done chan<- error) {
	for i := 0; i < len(data); i += chunk {
		end := min(i+chunk, len(data))

		if err := c.writeAll(data[i:end]); err != nil {
			done <- err
			return
		}
	}

	done <- nil
}

func (c *testClient) close() error {
	return c.conn.Close()
}

func startTestPipe(t *testing.T, timeout time.Duration) (*testSession, *testClient) {
	t.Helper()
	serverConn, clientConn := net.Pipe()
	session := newTestSession(serverConn, timeout)
	client := newTestClient(clientConn)
	go session.run()
	t.Cleanup(func() {
		if err := clientConn.Close(); err != nil {
			t.Logf("client close: %v", err)
		}

		if err := serverConn.Close(); err != nil {
			t.Logf("server close: %v", err)
		}
	})

	return session, client
}

func waitSession(t *testing.T, session *testSession) error {
	t.Helper()
	select {
	case err := <-session.done:
		return err
	case <-time.After(2 * time.Second):
		t.Fatal("server session did not finish")
		return nil
	}
}

func TestIntegrationMultipleTransactions(t *testing.T) {
	session, client := startTestPipe(t, 2*time.Second)
	if err := client.readReply(); err != nil || client.reply.Code != 220 {
		t.Fatalf("greeting: (%v, %d)", err, client.reply.Code)
	}

	cmd := smtp.CommandLine{Verb: []byte("EHLO"), Argument: []byte("client.example")}
	if err := client.sendCommandAndRead(&cmd); err != nil || client.reply.Code != 250 || len(client.reply.Lines) != 2 {
		t.Fatalf("EHLO: (%v, %d, %d lines)", err, client.reply.Code, len(client.reply.Lines))
	}

	for tx := 0; tx < 2; tx++ {
		mail := smtp.CommandLine{Verb: []byte("MAIL"), Path: []byte("sender@example.com"), Params: []smtp.Parameter{
			{Key: []byte("SIZE"), Value: []byte("100"), HasValue: true},
		}}
		if err := client.sendCommandAndRead(&mail); err != nil || client.reply.Code != 250 {
			t.Fatalf("transaction %d MAIL: (%v, %d)", tx, err, client.reply.Code)
		}

		for i := 0; i < 2; i++ {
			rcpt := smtp.CommandLine{Verb: []byte("RCPT"), Path: []byte("rcpt@example.com")}
			if err := client.sendCommandAndRead(&rcpt); err != nil || client.reply.Code != 250 {
				t.Fatalf("transaction %d RCPT %d: (%v, %d)", tx, i, err, client.reply.Code)
			}
		}

		data := smtp.CommandLine{Verb: []byte("DATA")}
		if err := client.sendCommandAndRead(&data); err != nil || client.reply.Code != 354 {
			t.Fatalf("transaction %d DATA: (%v, %d)", tx, err, client.reply.Code)
		}

		msg := []byte("Subject: test\r\n\r\n.first line\r\n..second line\r\n")
		if tx == 1 {
			msg = nil
		}

		if err := client.sendData(msg); err != nil {
			t.Fatalf("transaction %d sendData: %v", tx, err)
		}

		if err := client.readReply(); err != nil || client.reply.Code != 250 {
			t.Fatalf("transaction %d data reply: (%v, %d)", tx, err, client.reply.Code)
		}
	}

	noop := smtp.CommandLine{Verb: []byte("NOOP")}
	if err := client.sendCommandAndRead(&noop); err != nil || client.reply.Code != 250 {
		t.Fatalf("NOOP: (%v, %d)", err, client.reply.Code)
	}

	vrfy := smtp.CommandLine{Verb: []byte("VRFY"), Argument: []byte("user@example.com")}
	if err := client.sendCommandAndRead(&vrfy); err != nil || client.reply.Code != 252 {
		t.Fatalf("VRFY: (%v, %d)", err, client.reply.Code)
	}

	expn := smtp.CommandLine{Verb: []byte("EXPN"), Argument: []byte("list")}
	if err := client.sendCommandAndRead(&expn); err != nil || client.reply.Code != 502 {
		t.Fatalf("EXPN: (%v, %d)", err, client.reply.Code)
	}

	help := smtp.CommandLine{Verb: []byte("HELP")}
	if err := client.sendCommandAndRead(&help); err != nil || client.reply.Code != 214 {
		t.Fatalf("HELP: (%v, %d)", err, client.reply.Code)
	}

	quit := smtp.CommandLine{Verb: []byte("QUIT")}
	if err := client.sendCommandAndRead(&quit); err != nil || client.reply.Code != 221 {
		t.Fatalf("QUIT: (%v, %d)", err, client.reply.Code)
	}

	if err := waitSession(t, session); err != nil {
		t.Fatalf("server returned %v", err)
	}
}

func TestIntegrationPipeliningAndSplitWrites(t *testing.T) {
	session, client := startTestPipe(t, 2*time.Second)
	if err := client.readReply(); err != nil || client.reply.Code != 220 {
		t.Fatalf("greeting: (%v, %d)", err, client.reply.Code)
	}

	wire := []byte("EHLO client\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nNOOP\r\nQUIT\r\n")
	writeDone := make(chan error, 1)
	go client.writeFragmented(wire, 2, writeDone)

	wantCodes := []int{250, 250, 250, 250, 221}
	for i, want := range wantCodes {
		if err := client.readReply(); err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}

		if client.reply.Code != want {
			t.Fatalf("reply %d code = %d, want %d", i, client.reply.Code, want)
		}

		if i == 0 && len(client.reply.Lines) != 2 {
			t.Fatalf("EHLO lines = %d, want 2", len(client.reply.Lines))
		}
	}

	if err := <-writeDone; err != nil {
		t.Fatalf("split write: %v", err)
	}

	if err := waitSession(t, session); err != nil {
		t.Fatalf("server returned %v", err)
	}
}

func TestIntegrationRejectionsAndInvalidSequencing(t *testing.T) {
	session, client := startTestPipe(t, 2*time.Second)
	if err := client.readReply(); err != nil || client.reply.Code != 220 {
		t.Fatalf("greeting: (%v, %d)", err, client.reply.Code)
	}

	rcpt := smtp.CommandLine{Verb: []byte("RCPT"), Path: []byte("a@b")}
	if err := client.sendCommandAndRead(&rcpt); err != nil || client.reply.Code != 503 {
		t.Fatalf("RCPT before EHLO: (%v, %d)", err, client.reply.Code)
	}

	ehlo := smtp.CommandLine{Verb: []byte("EHLO"), Argument: []byte("client")}
	if err := client.sendCommandAndRead(&ehlo); err != nil || client.reply.Code != 250 {
		t.Fatalf("EHLO: (%v, %d)", err, client.reply.Code)
	}

	data := smtp.CommandLine{Verb: []byte("DATA")}
	if err := client.sendCommandAndRead(&data); err != nil || client.reply.Code != 503 {
		t.Fatalf("DATA before MAIL: (%v, %d)", err, client.reply.Code)
	}

	mail := smtp.CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b")}
	if err := client.sendCommandAndRead(&mail); err != nil || client.reply.Code != 250 {
		t.Fatalf("MAIL: (%v, %d)", err, client.reply.Code)
	}

	if err := client.sendCommandAndRead(&mail); err != nil || client.reply.Code != 503 {
		t.Fatalf("nested MAIL: (%v, %d)", err, client.reply.Code)
	}

	if err := client.sendCommandAndRead(&data); err != nil || client.reply.Code != 503 {
		t.Fatalf("DATA before RCPT: (%v, %d)", err, client.reply.Code)
	}

	rset := smtp.CommandLine{Verb: []byte("RSET")}
	if err := client.sendCommandAndRead(&rset); err != nil || client.reply.Code != 250 {
		t.Fatalf("RSET: (%v, %d)", err, client.reply.Code)
	}

	unknown := smtp.CommandLine{Verb: []byte("XFOO")}
	if err := client.sendCommandAndRead(&unknown); err != nil || client.reply.Code != 502 {
		t.Fatalf("unknown: (%v, %d)", err, client.reply.Code)
	}

	starttls := smtp.CommandLine{Verb: []byte("STARTTLS")}
	if err := client.sendCommandAndRead(&starttls); err != nil || client.reply.Code != 502 {
		t.Fatalf("STARTTLS: (%v, %d)", err, client.reply.Code)
	}

	if err := client.writeAll([]byte("BAD\r\n")); err != nil {
		t.Fatalf("bad syntax write: %v", err)
	}

	if err := client.readReply(); err != nil || client.reply.Code != 500 {
		t.Fatalf("bad syntax reply: (%v, %d)", err, client.reply.Code)
	}

	quit := smtp.CommandLine{Verb: []byte("QUIT")}
	if err := client.sendCommandAndRead(&quit); err != nil || client.reply.Code != 221 {
		t.Fatalf("QUIT: (%v, %d)", err, client.reply.Code)
	}

	if err := waitSession(t, session); err != nil {
		t.Fatalf("server returned %v", err)
	}
}

func TestIntegrationDisconnect(t *testing.T) {
	t.Run("after greeting", func(t *testing.T) {
		session, client := startTestPipe(t, 2*time.Second)
		if err := client.readReply(); err != nil || client.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, client.reply.Code)
		}

		if err := client.close(); err != nil {
			t.Fatalf("close: %v", err)
		}

		err := waitSession(t, session)
		if err == nil {
			t.Fatal("server returned nil on disconnect, want error")
		}
	})

	t.Run("during data", func(t *testing.T) {
		session, client := startTestPipe(t, 2*time.Second)
		if err := client.readReply(); err != nil || client.reply.Code != 220 {
			t.Fatalf("greeting: (%v, %d)", err, client.reply.Code)
		}

		ehlo := smtp.CommandLine{Verb: []byte("EHLO"), Argument: []byte("client")}
		if err := client.sendCommandAndRead(&ehlo); err != nil || client.reply.Code != 250 {
			t.Fatalf("EHLO: (%v, %d)", err, client.reply.Code)
		}

		mail := smtp.CommandLine{Verb: []byte("MAIL"), Path: []byte("a@b")}
		if err := client.sendCommandAndRead(&mail); err != nil || client.reply.Code != 250 {
			t.Fatalf("MAIL: (%v, %d)", err, client.reply.Code)
		}

		rcpt := smtp.CommandLine{Verb: []byte("RCPT"), Path: []byte("c@d")}
		if err := client.sendCommandAndRead(&rcpt); err != nil || client.reply.Code != 250 {
			t.Fatalf("RCPT: (%v, %d)", err, client.reply.Code)
		}

		data := smtp.CommandLine{Verb: []byte("DATA")}
		if err := client.sendCommandAndRead(&data); err != nil || client.reply.Code != 354 {
			t.Fatalf("DATA: (%v, %d)", err, client.reply.Code)
		}

		if err := client.writeAll([]byte("partial line\r\n")); err != nil {
			t.Fatalf("partial data write: %v", err)
		}

		if err := client.close(); err != nil {
			t.Fatalf("close: %v", err)
		}

		err := waitSession(t, session)
		if err == nil {
			t.Fatal("server returned nil on disconnect, want error")
		}
	})
}

func TestIntegrationTimeout(t *testing.T) {
	session, client := startTestPipe(t, 50*time.Millisecond)
	if err := client.readReply(); err != nil || client.reply.Code != 220 {
		t.Fatalf("greeting: (%v, %d)", err, client.reply.Code)
	}

	select {
	case err := <-session.done:
		if err == nil {
			t.Fatal("server returned nil on timeout")
		}

		netErr, ok := errors.AsType[net.Error](err)
		if !ok || !netErr.Timeout() {
			t.Fatalf("server error = %v, want timeout", err)
		}

	case <-time.After(2 * time.Second):
		t.Fatal("server did not time out")
	}
}
