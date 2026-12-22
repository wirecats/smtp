package smtp

import (
	"bytes"
	"errors"
	"slices"
	"testing"
)

func FuzzDecodeCommandLine(f *testing.F) {
	f.Add([]byte("NOOP\r\n"), uint16(4))
	f.Add([]byte("MAIL FROM:<a@example.com> SIZE=1\r\n"), uint16(1))
	f.Add([]byte("MAIL FROM:<\"a b\"@example.com> BODY=8BITMIME\r\n"), uint16(8))
	f.Add([]byte("MAIL FROM:<bad\r\n"), uint16(4))
	f.Add([]byte("NOOP\n"), uint16(0))
	f.Add([]byte(""), uint16(0))

	f.Fuzz(func(t *testing.T, data []byte, capHint uint16) {
		n := int(capHint % 33)
		params := make([]Parameter, n)
		var cmd CommandLine
		consumed, err := testDecoder.DecodeCommandLine(data, &cmd, params)
		if consumed < 0 || consumed > len(data) {
			t.Fatalf("consumed = %d for input length %d", consumed, len(data))
		}

		if err != nil {
			if consumed != 0 {
				t.Fatalf("error %v with consumed %d", err, consumed)
			}

			if len(cmd.Verb) != 0 || cmd.Argument != nil || cmd.Path != nil || cmd.Params != nil {
				t.Fatalf("destination not reset on error: %+v", cmd)
			}

			for i := range params {
				if params[i].Key != nil || params[i].Value != nil || params[i].HasValue {
					t.Fatalf("parameter %d not cleared on error: %+v", i, params[i])
				}
			}

			return
		}

		if consumed == 0 {
			t.Fatal("success with zero consumed input")
		}

		var first [MaxCommandLine]byte
		written, encErr := testEncoder.EncodeCommandLine(first[:], &cmd)
		if encErr != nil {
			t.Fatalf("re-encode after successful decode failed: %v", encErr)
		}

		params2 := make([]Parameter, len(cmd.Params))
		var cmd2 CommandLine
		consumed2, err2 := testDecoder.DecodeCommandLine(first[:written], &cmd2, params2)
		if err2 != nil || consumed2 != written {
			t.Fatalf("decode of re-encoded command: (%d, %v), want (%d, nil)", consumed2, err2, written)
		}

		var second [MaxCommandLine]byte
		written2, err3 := testEncoder.EncodeCommandLine(second[:], &cmd2)
		if err3 != nil {
			t.Fatalf("second encode failed: %v", err3)
		}

		if !bytes.Equal(first[:written], second[:written2]) {
			t.Fatalf("re-encode not idempotent: %q vs %q", first[:written], second[:written2])
		}

		// Reuse the destination and parameter descriptors.
		consumed3, err4 := testDecoder.DecodeCommandLine(data, &cmd, params)
		if (err4 == nil) != (err == nil) || consumed3 != consumed {
			t.Fatalf("reuse result changed: (%d, %v) vs (%d, %v)", consumed3, err4, consumed, err)
		}
	})
}

func FuzzDecodeReply(f *testing.F) {
	f.Add([]byte("250 OK\r\n"), uint16(4))
	f.Add([]byte("250-first\r\n250 second\r\n"), uint16(2))
	f.Add([]byte("250-first\r\n550 second\r\n"), uint16(2))
	f.Add([]byte("250 \r\n"), uint16(1))
	f.Add([]byte("250 OK\n"), uint16(1))
	f.Add([]byte(""), uint16(0))

	f.Fuzz(func(t *testing.T, data []byte, capHint uint16) {
		n := int(capHint % 9)
		lines := make([]ReplyLine, n)
		var reply Reply
		consumed, err := testDecoder.DecodeReply(data, &reply, lines)
		if consumed < 0 || consumed > len(data) {
			t.Fatalf("consumed = %d for input length %d", consumed, len(data))
		}

		if err != nil {
			if consumed != 0 {
				t.Fatalf("error %v with consumed %d", err, consumed)
			}

			if reply.Code != 0 || reply.Text != nil || reply.Lines != nil {
				t.Fatalf("reply not reset on error: %+v", reply)
			}

			for i := range lines {
				if lines[i].Code != 0 || lines[i].Text != nil {
					t.Fatalf("line %d not cleared on error: %+v", i, lines[i])
				}
			}

			return
		}

		if consumed == 0 || len(reply.Lines) == 0 {
			t.Fatalf("success with consumed=%d lines=%d", consumed, len(reply.Lines))
		}

		enc := make([]byte, len(reply.Lines)*MaxReplyLine)
		written, encErr := testEncoder.EncodeReply(enc, &reply)
		if encErr != nil {
			t.Fatalf("re-encode after successful decode failed: %v", encErr)
		}

		lines2 := make([]ReplyLine, len(reply.Lines))
		var reply2 Reply
		consumed2, err2 := testDecoder.DecodeReply(enc[:written], &reply2, lines2)
		if err2 != nil || consumed2 != written {
			t.Fatalf("decode of re-encoded reply: (%d, %v), want (%d, nil)", consumed2, err2, written)
		}

		enc2 := make([]byte, len(reply2.Lines)*MaxReplyLine)
		written2, err3 := testEncoder.EncodeReply(enc2, &reply2)
		if err3 != nil {
			t.Fatalf("second encode failed: %v", err3)
		}

		if !bytes.Equal(enc[:written], enc2[:written2]) {
			t.Fatalf("re-encode not idempotent: %q vs %q", enc[:written], enc2[:written2])
		}
	})
}

func FuzzDecodeData(f *testing.F) {
	f.Add([]byte(".\r\n"), uint16(8))
	f.Add([]byte("hello\r\n.\r\nQUIT\r\n"), uint16(16))
	f.Add([]byte("..dot\r\n.\r\n"), uint16(2))
	f.Add([]byte("bad\rX\r\n"), uint16(8))
	f.Add([]byte(".\r\n"), uint16(1))

	f.Fuzz(func(t *testing.T, data []byte, capHint uint16) {
		size := int(capHint % 33)
		dst := make([]byte, size)
		var dec Decoder

		consumed, written, done, err := dec.DecodeData(dst, data)
		if consumed < 0 || consumed > len(data) {
			t.Fatalf("consumed = %d for input length %d", consumed, len(data))
		}

		if written < 0 || written > len(dst) {
			t.Fatalf("written = %d for dst length %d", written, len(dst))
		}

		if err == nil && done && consumed > len(data) {
			t.Fatal("done consumed beyond input")
		}

		// Fragmented reuse with arbitrary chunk boundaries must not panic or loop.
		dec.Reset()
		pos := 0
		for pos < len(data) {
			chunk := int(capHint%7) + 1
			end := min(pos+chunk, len(data))

			c, w, d, e := dec.DecodeData(dst, data[pos:end])
			if c < 0 || c > end-pos || w < 0 || w > len(dst) {
				t.Fatalf("fragmented counts out of bounds: c=%d w=%d", c, w)
			}

			pos += c
			if d {
				break
			}

			if e != nil {
				if errors.Is(e, ErrBufferTooSmall) {
					if c == 0 && w == 0 {
						break
					}

					continue
				}

				break
			}

			if c == 0 && w == 0 {
				break
			}
		}

		var enc Encoder
		out := make([]byte, size)
		c, w, d, e := enc.EncodeData(out, data, true)
		if c < 0 || c > len(data) || w < 0 || w > len(out) {
			t.Fatalf("encode counts out of bounds: c=%d w=%d", c, w)
		}

		if e == nil && d && c != len(data) {
			t.Fatalf("encoder done with consumed %d of %d", c, len(data))
		}
	})
}

func FuzzCommandRoundTrip(f *testing.F) {
	f.Add([]byte("hello"), uint8(0))
	f.Add([]byte{'.', '\r', '\n', 1}, uint8(1))

	f.Fuzz(func(t *testing.T, data []byte, commandHint uint8) {
		if len(data) > 400 {
			data = data[:400]
		}

		buf := make([]byte, 0, len(data))
		for _, b := range data {
			if b == '\r' || b == '\n' || b == '\t' || b < 0x20 || b > 0x7e {
				b = 'a' + b%26
			}

			buf = append(buf, b)
		}

		var cmd CommandLine
		if commandHint%2 == 0 {
			cmd.Verb = []byte("XFOO")
			cmd.Argument = buf
		} else {
			cmd.Verb = []byte("NOOP")
			cmd.Argument = buf
		}

		dst := make([]byte, MaxCommandLine)
		written, err := testEncoder.EncodeCommandLine(dst, &cmd)
		if err != nil {
			return
		}

		params := make([]Parameter, 4)
		var decoded CommandLine
		var consumed int
		consumed, err = testDecoder.DecodeCommandLine(dst[:written], &decoded, params)
		if err != nil || consumed != written {
			t.Fatalf("decode round trip: (%d, %v)", consumed, err)
		}

		dst2 := make([]byte, MaxCommandLine)
		var written2 int
		written2, err = testEncoder.EncodeCommandLine(dst2, &decoded)
		if err != nil || written2 != written || !bytes.Equal(dst[:written], dst2[:written2]) {
			t.Fatalf("round trip mismatch: %q vs %q (%v)", dst[:written], dst2[:written2], err)
		}
	})
}

func FuzzReplyRoundTrip(f *testing.F) {
	f.Add([]byte("OK"), uint8(0))
	f.Add([]byte("multi\r\nline"), uint8(1))

	f.Fuzz(func(t *testing.T, data []byte, linesHint uint8) {
		if len(data) > 400 {
			data = data[:400]
		}

		buf := make([]byte, 0, len(data))
		for _, b := range data {
			if b == '\r' || b == '\n' || b == '\t' || b < 0x20 || b > 0x7e {
				b = 'a' + b%26
			}

			buf = append(buf, b)
		}

		reply := Reply{Code: 250, Text: buf}
		if linesHint%2 == 1 {
			half := len(buf) / 2
			reply = Reply{Code: 250, Lines: []ReplyLine{
				{Text: buf[:half]},
				{Text: buf[half:]},
			}}
		}

		dst := make([]byte, 2*MaxReplyLine)
		written, err := testEncoder.EncodeReply(dst, &reply)
		if err != nil {
			return
		}

		lines := make([]ReplyLine, 4)
		var decoded Reply
		var consumed int
		consumed, err = testDecoder.DecodeReply(dst[:written], &decoded, lines)
		if err != nil || consumed != written {
			t.Fatalf("decode round trip: (%d, %v)", consumed, err)
		}

		dst2 := make([]byte, 2*MaxReplyLine)
		var written2 int
		written2, err = testEncoder.EncodeReply(dst2, &decoded)
		if err != nil || written2 != written || !bytes.Equal(dst[:written], dst2[:written2]) {
			t.Fatalf("round trip mismatch: %q vs %q (%v)", dst[:written], dst2[:written2], err)
		}
	})
}

func FuzzDataRoundTrip(f *testing.F) {
	f.Add([]byte("hello.world"), uint8(0))
	f.Add([]byte(".leading\r\n.dot"), uint8(1))

	f.Fuzz(func(t *testing.T, data []byte, chunkHint uint8) {
		if len(data) > 2048 {
			data = data[:2048]
		}

		msg := make([]byte, 0, len(data)+64)
		lineLen := 0
		for _, b := range data {
			if b == '\r' || b == '\n' {
				b = 'x'
			}

			msg = append(msg, b)
			lineLen++
			if lineLen == 32 {
				msg = append(msg, '\r', '\n')
				lineLen = 0
			}
		}

		if lineLen > 0 {
			msg = append(msg, '\r', '\n')
		}

		chunkSize := int(chunkHint%17) + 1
		var enc Encoder
		wire := make([]byte, 0, len(msg)*2+8)
		tmp := make([]byte, 64)
		srcPos := 0
		for {
			final := srcPos == len(msg)
			var src []byte
			if !final {
				end := min(srcPos+chunkSize, len(msg))

				src = msg[srcPos:end]
			}

			consumed, written, done, err := enc.EncodeData(tmp, src, final)
			if err != nil {
				t.Fatalf("Encode: %v", err)
			}

			srcPos += consumed
			wire = append(wire, tmp[:written]...)
			if done {
				break
			}
		}

		var dec Decoder
		decoded := make([]byte, 0, len(msg))
		out := make([]byte, 64)
		srcPos = 0
		for {
			end := min(srcPos+chunkSize, len(wire))

			used := 0
			for {
				consumed, written, done, err := dec.DecodeData(out[used:], wire[srcPos:end])
				if errors.Is(err, ErrBufferTooSmall) {
					srcPos += consumed
					used += written
					out = slices.Grow(out, 64)
					out = out[:len(out)+64]
					continue
				}

				if err != nil {
					t.Fatalf("Decode: %v", err)
				}

				srcPos += consumed
				used += written
				if done {
					if srcPos != len(wire) {
						t.Fatalf("trailing wire bytes: %d of %d", srcPos, len(wire))
					}

					decoded = append(decoded, out[:used]...)
					if !bytes.Equal(decoded, msg) {
						t.Fatalf("round trip mismatch: got %q want %q", decoded, msg)
					}

					return
				}

				decoded = append(decoded, out[:used]...)
				break
			}

			if srcPos == len(wire) {
				t.Fatal("decoder did not finish")
			}
		}
	})
}
