package smtp

import (
	"bytes"
	"testing"
)

var (
	benchInt     int
	benchBool    bool
	errBenchSink error
)

func dataBenchMessage(size int) []byte {
	var buf bytes.Buffer
	for buf.Len() < size {
		buf.WriteString("Line with some typical message content . inside.\r\n")
		if buf.Len()%100 < 20 {
			buf.WriteString(".leading dot line\r\n")
		}
	}

	return buf.Bytes()
}

func BenchmarkEncodeCommandMail(b *testing.B) {
	cmd := Command{
		Command: []byte("MAIL"),
		Path:    []byte("\"user name\"@example.com"),
		Params: []Parameter{
			{Key: []byte("SIZE"), Value: []byte("123456"), HasValue: true},
			{Key: []byte("BODY"), Value: []byte("8BITMIME"), HasValue: true},
			{Key: []byte("SMTPUTF8")},
		},
	}
	dst := make([]byte, MaxCommandLine)
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(64))
	for b.Loop() {
		n, err = testEncoder.EncodeCommand(dst, &cmd)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkEncodeCommandNearLimit(b *testing.B) {
	cmd := Command{Command: []byte("NOOP"), Argument: bytes.Repeat([]byte("a"), 505)}
	dst := make([]byte, MaxCommandLine)
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(MaxCommandLine))
	for b.Loop() {
		n, err = testEncoder.EncodeCommand(dst, &cmd)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeCommandMail(b *testing.B) {
	src := []byte("MAIL FROM:<\"user name\"@example.com> SIZE=123456 BODY=8BITMIME SMTPUTF8\r\n")
	params := make([]Parameter, 4)
	var cmd Command
	cmdPtr := &cmd
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeCommand(src, cmdPtr, params)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeCommandNearLimit(b *testing.B) {
	src := []byte("NOOP " + string(bytes.Repeat([]byte("a"), 505)) + "\r\n")
	var cmd Command
	cmdPtr := &cmd
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeCommand(src, cmdPtr, nil)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeCommandMalformed(b *testing.B) {
	src := []byte("MAIL FROM:<bad> BAD=\r\n")
	var cmd Command
	cmdPtr := &cmd
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeCommand(src, cmdPtr, nil)
	}
	errBenchSink = err
}

func BenchmarkDecodeCommandInsufficientDescriptors(b *testing.B) {
	src := []byte("MAIL FROM:<a@b> A=1 B=2 C=3\r\n")
	params := make([]Parameter, 2)
	var cmd Command
	cmdPtr := &cmd
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeCommand(src, cmdPtr, params)
	}
	errBenchSink = err
}

func BenchmarkEncodeReplySingle(b *testing.B) {
	reply := Reply{Code: 250, Text: []byte("2.1.0 OK")}
	dst := make([]byte, MaxReplyLine)
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(12))
	for b.Loop() {
		n, err = testEncoder.EncodeReply(dst, &reply)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeReplySingle(b *testing.B) {
	src := []byte("250 2.1.0 OK\r\n")
	lines := make([]ReplyLine, 4)
	var reply Reply
	replyPtr := &reply
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkEncodeReplyMultiline(b *testing.B) {
	reply := Reply{Code: 250, Lines: []ReplyLine{
		{Text: []byte("mail.example")},
		{Text: []byte("SIZE 1048576")},
		{Text: []byte("PIPELINING")},
		{Text: []byte("HELP")},
	}}
	dst := make([]byte, 4*MaxReplyLine)
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(56)
	for b.Loop() {
		n, err = testEncoder.EncodeReply(dst, &reply)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeReplyMultiline(b *testing.B) {
	src := []byte("250-mail.example\r\n250-SIZE 1048576\r\n250-PIPELINING\r\n250 HELP\r\n")
	lines := make([]ReplyLine, 8)
	var reply Reply
	replyPtr := &reply
	var n int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		n, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	benchInt = n
	errBenchSink = err
}

func BenchmarkDecodeReplyMalformed(b *testing.B) {
	src := []byte("250-first\r\n550 inconsistent\r\n")
	lines := make([]ReplyLine, 4)
	var reply Reply
	replyPtr := &reply
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	errBenchSink = err
}

func BenchmarkDecodeReplyInsufficientDescriptors(b *testing.B) {
	src := []byte("250-a\r\n250-b\r\n250-c\r\n")
	lines := make([]ReplyLine, 2)
	var reply Reply
	replyPtr := &reply
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		_, err = testDecoder.DecodeReply(src, replyPtr, lines)
	}
	errBenchSink = err
}

func BenchmarkEncodeData(b *testing.B) {
	msg := dataBenchMessage(4096)
	var enc Encoder
	dst := make([]byte, len(msg)+len(msg)/10+16)
	var written int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(msg)))
	for b.Loop() {
		enc.Reset()
		_, written, done, err = enc.EncodeData(dst, msg, true)
	}
	benchInt = written
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeData(b *testing.B) {
	msg := dataBenchMessage(4096)
	var enc Encoder
	wire := make([]byte, len(msg)+len(msg)/10+16)
	_, written, _, err := enc.EncodeData(wire, msg, true)
	if err != nil {
		b.Fatal(err)
	}

	wire = wire[:written]
	var dec Decoder
	dst := make([]byte, len(msg)+16)
	var consumed, out int
	var done bool
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		dec.Reset()
		consumed, out, done, err = dec.DecodeData(dst, wire)
	}
	benchInt = consumed + out
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeDataFragmented(b *testing.B) {
	msg := []byte("hello\r\n.world\r\n\r\n")
	var enc Encoder
	wire := make([]byte, 64)
	_, n, _, err := enc.EncodeData(wire, msg, true)
	if err != nil {
		b.Fatal(err)
	}

	wire = wire[:n]
	var dec Decoder
	dst := make([]byte, len(msg)+4)
	var consumed, written, offset int
	var done bool
	b.ReportAllocs()
	b.SetBytes(int64(len(wire)))
	for b.Loop() {
		dec.Reset()
		offset = 0
		for j := 0; j < len(wire); j++ {
			consumed, written, done, err = dec.DecodeData(dst[offset:], wire[j:j+1])
			if err != nil {
				b.Fatal(err)
			}

			offset += written
		}
	}
	benchInt = consumed + offset
	benchBool = done
	errBenchSink = err
}

func BenchmarkEncodeDataFragmented(b *testing.B) {
	msg := []byte("hello\r\n.world\r\n\r\n")
	dst := make([]byte, 64)
	var enc Encoder
	var consumed, written, offset int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(msg)))
	for b.Loop() {
		enc.Reset()
		offset = 0
		for j := 0; j < len(msg); j++ {
			consumed, written, done, err = enc.EncodeData(dst[offset:], msg[j:j+1], j == len(msg)-1)
			if err != nil {
				b.Fatal(err)
			}

			offset += written
		}
	}
	benchInt = consumed + offset
	benchBool = done
	errBenchSink = err
}

func BenchmarkEncodeDataInsufficientCapacity(b *testing.B) {
	msg := []byte("hello\r\n")
	var enc Encoder
	var err error
	var consumed, written int
	var done bool
	b.ReportAllocs()
	for b.Loop() {
		enc.Reset()
		consumed, written, done, err = enc.EncodeData(nil, msg, false)
	}
	benchInt = consumed + written
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeDataMalformed(b *testing.B) {
	src := []byte("hello\rX\r\n")
	var dec Decoder
	dst := make([]byte, 64)
	var consumed, written int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		dec.Reset()
		consumed, written, done, err = dec.DecodeData(dst, src)
	}
	benchInt = consumed + written
	benchBool = done
	errBenchSink = err
}

func BenchmarkDecodeDataInsufficientCapacity(b *testing.B) {
	src := []byte("hello\r\n.\r\n")
	var dec Decoder
	var consumed, written int
	var done bool
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		dec.Reset()
		consumed, written, done, err = dec.DecodeData(nil, src)
	}
	benchInt = consumed + written
	benchBool = done
	errBenchSink = err
}

func BenchmarkReuseCommand(b *testing.B) {
	src := []byte("RCPT TO:<postmaster@example.com> NOTIFY=FAILURE\r\n")
	params := make([]Parameter, 2)
	dst := make([]byte, MaxCommandLine)
	var cmd Command
	cmdPtr := &cmd
	var written int
	var err error
	b.ReportAllocs()
	b.SetBytes(int64(len(src)))
	for b.Loop() {
		*cmdPtr = Command{}
		_, err = testDecoder.DecodeCommand(src, cmdPtr, params)
		if err != nil {
			b.Fatal(err)
		}

		written, err = testEncoder.EncodeCommand(dst, cmdPtr)
		if err != nil {
			b.Fatal(err)
		}
	}
	benchInt = written
	errBenchSink = err
}
