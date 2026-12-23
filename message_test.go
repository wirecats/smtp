package smtp_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/wirecats/smtp"
)

var testEncoder smtp.Encoder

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
}
