package smtp

import (
	"bytes"
	"errors"
	"testing"
)

func TestAuditBytes(t *testing.T) {
	inputs := [][]byte{
		[]byte("short key=value"),
		[]byte("длинный\rключ=значение"),
		bytes.Repeat([]byte("a"), 4096),
	}

	var idx int
	var left, right []byte
	var found bool
	var equal bool

	for _, input := range inputs {
		equalCopy := bytes.Clone(input)
		t.Run("LastIndexByte", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				idx = bytes.LastIndexByte(input, '@')
			})
			if allocs != 0 {
				t.Fatalf("LastIndexByte allocs = %v, want 0", allocs)
			}

			allocInt = idx
		})

		t.Run("Cut", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				left, right, found = bytes.Cut(input, []byte("="))
			})
			if allocs != 0 {
				t.Fatalf("Cut allocs = %v, want 0", allocs)
			}

			allocInt = len(left) + len(right)
			allocBool = found
		})

		t.Run("IndexByte", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				idx = bytes.IndexByte(input, '\r')
			})
			if allocs != 0 {
				t.Fatalf("IndexByte allocs = %v, want 0", allocs)
			}

			allocInt = idx
		})

		t.Run("Equal", func(t *testing.T) {
			allocs := runAllocSeries(func() {
				equal = bytes.Equal(input, equalCopy)
			})
			if allocs != 0 {
				t.Fatalf("Equal allocs = %v, want 0", allocs)
			}

			allocBool = equal
		})
	}
}

func TestAuditDecode(t *testing.T) {
	params := make([]Parameter, 8)
	var cmd CommandLine

	fixtures := []struct {
		name      string
		src       []byte
		wantErr   error
		wantUsed  bool
		checkPath bool
	}{
		{"mail typical", []byte("MAIL FROM:<\"a b\"@example.com> SIZE=12345 SMTPUTF8 BODY=8BITMIME\r\n"), nil, true, true},
		{"rcpt postmaster", []byte("RCPT TO:<Postmaster>\r\n"), nil, true, true},
		{"noop", []byte("NOOP\r\n"), nil, true, false},
		{"malformed param", []byte("MAIL FROM:<a@b> SIZE=\r\n"), ErrInvalidSyntax, false, false},
		{"non ascii param", []byte("MAIL FROM:<a@b> X=\xff\r\n"), ErrUnsupported, false, false},
		{"incomplete", []byte("MAIL FROM:<a@b> SI"), ErrIncomplete, false, false},
		{"descriptor exhausted", []byte("MAIL FROM:<a@b> A=1 B=2 C=3 D=4 E=5 F=6 G=7 H=8 I=9\r\n"), ErrDescriptorExhausted, false, false},
	}

	var consumed int
	var err error
	for _, fx := range fixtures {
		t.Run(fx.name, func(t *testing.T) {
			allocs := runAllocSeries(func() {
				consumed, err = testDecoder.DecodeCommandLine(fx.src, &cmd, params)
			})
			if allocs != 0 {
				t.Fatalf("DecodeCommandLine allocs = %v, want 0", allocs)
			}

			if !errors.Is(err, fx.wantErr) {
				t.Fatalf("DecodeCommandLine err = %v, want %v", err, fx.wantErr)
			}

			if fx.wantUsed {
				if consumed != len(fx.src) {
					t.Fatalf("consumed = %d, want %d", consumed, len(fx.src))
				}
			} else if consumed != 0 {
				t.Fatalf("consumed = %d, want 0", consumed)
			}

			if fx.checkPath {
				pathIdx := bytes.Index(fx.src[:consumed], cmd.Path)
				if pathIdx < 0 || len(cmd.Path) == 0 || &cmd.Path[0] != &fx.src[pathIdx] {
					t.Fatalf("CommandLine.Path does not alias input")
				}
			}
		})
	}
}
