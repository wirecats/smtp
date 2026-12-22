package smtp_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/wirecats/smtp"
)

var (
	testEncoder smtp.Encoder
	testDecoder smtp.Decoder
)

func TestEncodeMessage(t *testing.T) {
	tests := []struct {
		name    string
		msg     smtp.Message
		want    string
		wantErr error
	}{
		{
			name: "headers and body",
			msg: smtp.Message{
				From:       "sender@example.com",
				Recipients: []string{"one@example.com", "two@example.com"},
				Subject:    "Hello",
				Headers:    []smtp.Header{{Name: "X-Test", Value: "value"}},
				Body:       []byte("Line 1\nLine 2\rLine 3\r\n"),
			},
			want: "From: sender@example.com\r\n" +
				"To: one@example.com, two@example.com\r\n" +
				"Subject: Hello\r\n" +
				"X-Test: value\r\n" +
				"\r\n" +
				"Line 1\r\nLine 2\r\nLine 3\r\n",
		},
		{
			name: "empty body",
			msg: smtp.Message{
				From:       "sender@example.com",
				Recipients: []string{"rcpt@example.com"},
				Subject:    "Empty",
			},
			want: "From: sender@example.com\r\nTo: rcpt@example.com\r\nSubject: Empty\r\n\r\n",
		},
		{
			name: "body gets final crlf",
			msg: smtp.Message{
				From:       "sender@example.com",
				Recipients: []string{"rcpt@example.com"},
				Body:       []byte("no newline"),
			},
			want: "From: sender@example.com\r\nTo: rcpt@example.com\r\n\r\nno newline\r\n",
		},
		{
			name: "null reverse path",
			msg: smtp.Message{
				Recipients: []string{"rcpt@example.com"},
				Body:       []byte("\r\n"),
			},
			want: "To: rcpt@example.com\r\n\r\n\r\n",
		},
		{
			name:    "from injection",
			msg:     smtp.Message{From: "a@b\r\nRCPT TO:<evil@example.com>"},
			wantErr: smtp.ErrInvalidSyntax,
		},
		{
			name:    "recipient injection",
			msg:     smtp.Message{Recipients: []string{"a@b\nX: y"}},
			wantErr: smtp.ErrInvalidSyntax,
		},
		{
			name:    "subject injection",
			msg:     smtp.Message{Subject: "a\rb"},
			wantErr: smtp.ErrInvalidSyntax,
		},
		{
			name:    "header empty name",
			msg:     smtp.Message{Headers: []smtp.Header{{Name: "", Value: "v"}}},
			wantErr: smtp.ErrInvalidSyntax,
		},
		{
			name:    "header bad name",
			msg:     smtp.Message{Headers: []smtp.Header{{Name: "Bad:Name", Value: "v"}}},
			wantErr: smtp.ErrInvalidSyntax,
		},
		{
			name:    "header bad value",
			msg:     smtp.Message{Headers: []smtp.Header{{Name: "X-Test", Value: "v\r\nInjected: no"}}},
			wantErr: smtp.ErrInvalidSyntax,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			length, err := testEncoder.MessageLength(&tt.msg)
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("MessageLength err = %v, want %v", err, tt.wantErr)
				}

				if length != 0 {
					t.Fatalf("MessageLength = %d, want 0", length)
				}

				var written int
				written, err = testEncoder.EncodeMessage(make([]byte, 16), &tt.msg)
				if !errors.Is(err, tt.wantErr) || written != 0 {
					t.Fatalf("EncodeMessage error = (%d, %v), want (0, %v)", written, err, tt.wantErr)
				}

				return
			}

			if err != nil {
				t.Fatalf("MessageLength error = %v", err)
			}

			if length != len(tt.want) {
				t.Fatalf("MessageLength = %d, want %d", length, len(tt.want))
			}

			dst := make([]byte, length)
			var written int
			written, err = testEncoder.EncodeMessage(dst, &tt.msg)
			if err != nil {
				t.Fatalf("EncodeMessage error = %v", err)
			}

			if written != length || string(dst[:written]) != tt.want {
				t.Fatalf("EncodeMessage = %q (%d), want %q", dst[:written], written, tt.want)
			}

			if length > 0 {
				short := make([]byte, length-1)
				written, err = testEncoder.EncodeMessage(short, &tt.msg)
				if !errors.Is(err, smtp.ErrBufferTooSmall) || written != 0 {
					t.Fatalf("short buffer = (%d, %v), want (0, ErrBufferTooSmall)", written, err)
				}
			}
		})
	}

	if _, err := testEncoder.MessageLength(nil); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("testEncoder.MessageLength(nil) err = %v", err)
	}

	if _, err := testEncoder.EncodeMessage(make([]byte, 16), nil); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("nil EncodeMessage err = %v", err)
	}

	if err := testEncoder.ValidateMessage(nil); !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("testEncoder.ValidateMessage(nil) err = %v", err)
	}
}

func TestMessageLineLimits(t *testing.T) {
	maxLine := smtp.MaxDataLine - 2

	checkRejected := func(t *testing.T, msg *smtp.Message, wantErr error) {
		t.Helper()

		if err := testEncoder.ValidateMessage(msg); !errors.Is(err, wantErr) {
			t.Fatalf("ValidateMessage = %v, want %v", err, wantErr)
		}

		if _, err := testEncoder.MessageLength(msg); !errors.Is(err, wantErr) {
			t.Fatalf("MessageLength = %v, want %v", err, wantErr)
		}

		if _, err := testEncoder.EncodeMessage(make([]byte, 8192), msg); !errors.Is(err, wantErr) {
			t.Fatalf("EncodeMessage = %v, want %v", err, wantErr)
		}
	}

	checkAccepted := func(t *testing.T, msg *smtp.Message) {
		t.Helper()

		if err := testEncoder.ValidateMessage(msg); err != nil {
			t.Fatalf("ValidateMessage: %v", err)
		}

		length, err := testEncoder.MessageLength(msg)
		if err != nil {
			t.Fatalf("MessageLength: %v", err)
		}

		dst := make([]byte, length)
		if _, err := testEncoder.EncodeMessage(dst, msg); err != nil {
			t.Fatalf("EncodeMessage: %v", err)
		}
	}

	baseRecipients := []string{"r@example.com"}

	t.Run("subject boundary", func(t *testing.T) {
		okSubject := strings.Repeat("a", maxLine-len("Subject: "))
		checkAccepted(t, &smtp.Message{Recipients: baseRecipients, Subject: okSubject})
		checkRejected(t, &smtp.Message{Recipients: baseRecipients, Subject: okSubject + "a"}, smtp.ErrLimitExceeded)
	})

	t.Run("from mailbox boundary", func(t *testing.T) {
		okDomain := strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
		okFrom := strings.Repeat("a", 64) + "@" + okDomain
		checkAccepted(t, &smtp.Message{From: okFrom, Recipients: baseRecipients})
		checkRejected(t, &smtp.Message{From: okFrom + "x", Recipients: baseRecipients}, smtp.ErrLimitExceeded)

		checkRejected(t, &smtp.Message{From: "not-a-mailbox", Recipients: baseRecipients}, smtp.ErrInvalidSyntax)
		checkRejected(t, &smtp.Message{Recipients: []string{"good@example.com", "bad"}}, smtp.ErrInvalidSyntax)
	})

	t.Run("long To recipient list", func(t *testing.T) {
		recipients := make([]string, 50)
		for i := range recipients {
			recipients[i] = fmt.Sprintf("user%02d@example.com", i)
		}

		checkRejected(t, &smtp.Message{Recipients: recipients}, smtp.ErrLimitExceeded)
	})

	t.Run("custom header boundary", func(t *testing.T) {
		name := "X-Test"
		okValue := strings.Repeat("v", maxLine-len(name)-2)
		checkAccepted(t, &smtp.Message{
			Recipients: baseRecipients,
			Headers:    []smtp.Header{{Name: name, Value: okValue}},
		})
		checkRejected(t, &smtp.Message{
			Recipients: baseRecipients,
			Headers:    []smtp.Header{{Name: name, Value: okValue + "v"}},
		}, smtp.ErrLimitExceeded)
	})

	t.Run("body boundary", func(t *testing.T) {
		okLine := strings.Repeat("b", maxLine)
		checkAccepted(t, &smtp.Message{Recipients: baseRecipients, Body: []byte(okLine)})
		checkAccepted(t, &smtp.Message{Recipients: baseRecipients, Body: []byte(okLine + "\r\n" + okLine)})
		checkRejected(t, &smtp.Message{Recipients: baseRecipients, Body: []byte(okLine + "b")}, smtp.ErrLimitExceeded)
		checkRejected(t, &smtp.Message{Recipients: baseRecipients, Body: []byte(okLine + "\n" + okLine + "b")}, smtp.ErrLimitExceeded)
	})

	t.Run("SendMessage rejects before transaction and matches EncodeMessage", func(t *testing.T) {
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

		bad := &smtp.Message{
			From:       "a@example.com",
			Recipients: baseRecipients,
			Body:       []byte(strings.Repeat("b", maxLine+1)),
		}
		if err := c.SendMessage(bad); !errors.Is(err, smtp.ErrLimitExceeded) {
			t.Fatalf("SendMessage oversized body = %v, want ErrLimitExceeded", err)
		}

		if got := len(handler.snapshot()); got != 0 {
			t.Fatalf("captured messages after rejected SendMessage = %d, want 0", got)
		}

		msg := &smtp.Message{
			From:       "a@example.com",
			Recipients: baseRecipients,
			Subject:    "boundary",
			Body:       []byte(strings.Repeat("b", maxLine)),
		}
		if err := c.SendMessage(msg); err != nil {
			t.Fatalf("SendMessage valid boundary message: %v", err)
		}

		length, err := testEncoder.MessageLength(msg)
		if err != nil {
			t.Fatalf("MessageLength: %v", err)
		}

		wantData := make([]byte, length)
		if _, err := testEncoder.EncodeMessage(wantData, msg); err != nil {
			t.Fatalf("EncodeMessage: %v", err)
		}

		messages := handler.snapshot()
		if len(messages) != 1 || !bytes.Equal(messages[0].Data, wantData) {
			t.Fatalf("captured SendMessage data does not match EncodeMessage")
		}

		if err := c.Quit(); err != nil {
			t.Fatalf("Quit: %v", err)
		}

		if err := waitRunnerDone(t, runner.done); err != nil {
			t.Fatalf("ServeConn: %v", err)
		}
	})
}

func TestSendMessageValidatesBeforeTransaction(t *testing.T) {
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

	rejectCases := []struct {
		name string
		msg  *smtp.Message
		err  error
	}{
		{
			name: "invalid second recipient",
			msg: &smtp.Message{
				From:       "a@example.com",
				Recipients: []string{"good@example.com", "bad"},
				Body:       []byte("hello"),
			},
			err: smtp.ErrInvalidSyntax,
		},
		{
			name: "invalid from path",
			msg: &smtp.Message{
				From:       "not-a-mailbox",
				Recipients: []string{"good@example.com"},
				Body:       []byte("hello"),
			},
			err: smtp.ErrInvalidSyntax,
		},
		{
			name: "long subject",
			msg: &smtp.Message{
				From:       "a@example.com",
				Recipients: []string{"good@example.com"},
				Subject:    strings.Repeat("s", smtp.MaxDataLine-2-len("Subject: ")+1),
				Body:       []byte("hello"),
			},
			err: smtp.ErrLimitExceeded,
		},
		{
			name: "long To list",
			msg: &smtp.Message{
				From:       "a@example.com",
				Recipients: longRecipientList(),
				Body:       []byte("hello"),
			},
			err: smtp.ErrLimitExceeded,
		},
	}

	for _, tc := range rejectCases {
		t.Run(tc.name, func(t *testing.T) {
			if err := c.SendMessage(tc.msg); !errors.Is(err, tc.err) {
				t.Fatalf("SendMessage = %v, want %v", err, tc.err)
			}
		})
	}

	if got := len(handler.snapshot()); got != 0 {
		t.Fatalf("captured messages after rejected SendMessage = %d, want 0", got)
	}

	if err := c.SendMessage(&smtp.Message{
		From:       "a@example.com",
		Recipients: []string{"good@example.com"},
		Body:       []byte("hello"),
	}); err != nil {
		t.Fatalf("SendMessage after validation failures: %v", err)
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

func longRecipientList() []string {
	recipients := make([]string, 50)
	for i := range recipients {
		recipients[i] = fmt.Sprintf("user%02d@example.com", i)
	}

	return recipients
}

func TestClientSendMessageEdgeCases(t *testing.T) {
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

	okLine := strings.Repeat("x", smtp.MaxDataLine-2)
	bodies := [][]byte{
		nil,
		[]byte("a"),
		[]byte("a\r"),
		[]byte("a\n"),
		[]byte("a\r\n"),
		[]byte("\r\n"),
		[]byte("\r\n\r\n"),
		[]byte("a\rb"),
		[]byte("line1\nline2\rline3\r\n"),
		[]byte(".leading\r\n..two\r\n.\r\n"),
		[]byte(okLine + "\r\n" + okLine),
		[]byte(strings.Repeat("abcd\r\n", 1500) + "tail"),
	}

	for i, body := range bodies {
		msg := &smtp.Message{
			From:       "a@example.com",
			Recipients: []string{"r@example.com"},
			Subject:    "edge",
			Body:       body,
		}

		if err := c.SendMessage(msg); err != nil {
			t.Fatalf("case %d SendMessage: %v", i, err)
		}

		length, err := testEncoder.MessageLength(msg)
		if err != nil {
			t.Fatalf("case %d MessageLength: %v", i, err)
		}

		want := make([]byte, length)
		if _, err := testEncoder.EncodeMessage(want, msg); err != nil {
			t.Fatalf("case %d EncodeMessage: %v", i, err)
		}

		messages := handler.snapshot()
		if len(messages) != i+1 {
			t.Fatalf("case %d captured messages = %d, want %d", i, len(messages), i+1)
		}

		if !bytes.Equal(messages[i].Data, want) {
			t.Fatalf("case %d SendMessage data differs from EncodeMessage", i)
		}
	}

	if err := c.Quit(); err != nil {
		t.Fatalf("Quit: %v", err)
	}

	if err := waitRunnerDone(t, runner.done); err != nil {
		t.Fatalf("ServeConn: %v", err)
	}
}

func TestClientSendMessage(t *testing.T) {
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

	msg := &smtp.Message{
		From:       "sender@example.com",
		Recipients: []string{"one@example.com", "two@example.com"},
		Subject:    "Test",
		Body:       []byte("Hello\nWorld"),
	}
	if err := c.SendMessage(msg); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}

	wantLen, err := testEncoder.MessageLength(msg)
	if err != nil {
		t.Fatalf("MessageLength: %v", err)
	}

	wantData := make([]byte, wantLen)
	if _, err = testEncoder.EncodeMessage(wantData, msg); err != nil {
		t.Fatalf("EncodeMessage: %v", err)
	}

	messages := handler.snapshot()
	if len(messages) != 1 {
		t.Fatalf("captured messages = %d, want 1", len(messages))
	}

	if messages[0].From != "sender@example.com" ||
		len(messages[0].Recipients) != 2 ||
		!bytes.Equal(messages[0].Data, wantData) {
		t.Fatalf("captured message = %+v, want data %q", messages[0], wantData)
	}

	err = c.SendMessage(nil)
	if !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("nil SendMessage err = %v", err)
	}

	err = c.SendMessage(&smtp.Message{})
	if !errors.Is(err, smtp.ErrInvalidArgument) {
		t.Fatalf("no recipients SendMessage err = %v", err)
	}

	err = c.SendMessage(&smtp.Message{
		From:       "sender@example.com",
		Recipients: []string{"rcpt@example.com"},
		Subject:    "bad\r\nheader",
	})
	if !errors.Is(err, smtp.ErrInvalidSyntax) {
		t.Fatalf("invalid message SendMessage err = %v", err)
	}

	err = c.Quit()
	if err != nil {
		t.Fatalf("Quit: %v", err)
	}

	err = c.Close()
	if err != nil {
		t.Fatalf("Close: %v", err)
	}

	err = waitRunnerDone(t, runner.done)
	if err != nil {
		t.Fatalf("ServeConn returned %v", err)
	}
}
