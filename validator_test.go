package smtp

import (
	"errors"
	"testing"
)

func TestValidator(t *testing.T) {
	var zero Validator
	if err := zero.ValidateMailbox("sender@example.com"); err != nil {
		t.Fatalf("zero ValidateMailbox: %v", err)
	}

	if err := zero.ValidateMailbox("почта@example.com"); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("zero ValidateMailbox non-ASCII = %v, want ErrUnsupported", err)
	}

	utf8Validator := NewValidator(WithSMTPUTF8(true))
	if err := utf8Validator.ValidateMailbox("почта@example.com"); err != nil {
		t.Fatalf("UTF-8 ValidateMailbox: %v", err)
	}

	if err := utf8Validator.ValidateDomain("пример.рф"); err != nil {
		t.Fatalf("UTF-8 ValidateDomain: %v", err)
	}

	if err := utf8Validator.ValidateHeaderValue("Привет"); err != nil {
		t.Fatalf("UTF-8 ValidateHeaderValue: %v", err)
	}

	msg := &Message{
		From:       "почта@example.com",
		Recipients: []string{"recipient@example.com"},
		Subject:    "Привет",
		Body:       []byte("тело"),
	}
	if err := utf8Validator.ValidateMessage(msg); err != nil {
		t.Fatalf("UTF-8 ValidateMessage: %v", err)
	}

	if err := zero.ValidateMessage(msg); !errors.Is(err, ErrUnsupported) {
		t.Fatalf("zero ValidateMessage non-ASCII = %v, want ErrUnsupported", err)
	}

	if err := utf8Validator.ValidateMessage(nil); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("ValidateMessage(nil) = %v, want ErrInvalidArgument", err)
	}
}
