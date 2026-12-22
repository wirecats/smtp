// Command smtp-server is a development-only SMTP example built on the
// reusable smtp.Server library. It is not a production MTA, performs no real
// mail delivery, and never relays mail.
package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/wirecats/smtp"
)

type discardHandler struct{}

// HandleMessage streams accepted message data through a fixed-size buffer and
// discards it. Memory use stays bounded regardless of message size.
func (*discardHandler) HandleMessage(_ context.Context, _ smtp.Envelope, data io.Reader) error {
	var buf [4096]byte
	for {
		_, err := data.Read(buf[:])
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}

			return err
		}
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:2525", "TCP listen address; defaults to loopback")
	timeout := flag.Duration("timeout", 2*time.Minute, "per-operation network deadline")
	maxMessage := flag.Int64("max-message", 1<<20, "maximum accepted DATA message size in octets")
	maxRecipients := flag.Int("max-recipients", 100, "maximum recipients per transaction")
	flag.Parse()

	if *timeout <= 0 || *maxMessage <= 0 || *maxRecipients <= 0 {
		return errors.New("timeout, max-message, and max-recipients must be positive")
	}

	srv := smtp.NewServer(smtp.ServerConfig{
		Hostname:       "localhost",
		Timeout:        *timeout,
		MaxMessageSize: *maxMessage,
		MaxRecipients:  *maxRecipients,
		Handler:        &discardHandler{},
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", *addr)
	if err != nil {
		return err
	}

	log.Printf("smtp-server: listening on %s (development example; no delivery or relaying)", ln.Addr())

	err = srv.Serve(ctx, ln)
	if err != nil {
		return err
	}

	if ctx.Err() != nil {
		log.Printf("smtp-server: shutdown complete")
	}

	return nil
}

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
