// Command smtp-server is a development-only SMTP example built on the
// reusable smtp.Server library. It is not a production MTA, performs no real
// mail delivery, and never relays mail.
package main

import (
	"context"
	"crypto/tls"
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
	tlsCert := flag.String("tls-cert", "", "PEM certificate path to enable STARTTLS (requires -tls-key)")
	tlsKey := flag.String("tls-key", "", "PEM private key path to enable STARTTLS (requires -tls-cert)")
	authUser := flag.String("auth-user", "", "username enabling AUTH PLAIN/LOGIN")
	authPass := flag.String("auth-pass", "", "password enabling AUTH PLAIN/LOGIN")
	requireAuth := flag.Bool("require-auth", false, "require AUTH before MAIL")
	flag.Parse()

	if *timeout <= 0 || *maxMessage <= 0 || *maxRecipients <= 0 {
		return errors.New("timeout, max-message, and max-recipients must be positive")
	}

	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("tls-cert and tls-key must be provided together")
	}

	if *requireAuth && *authUser == "" {
		return errors.New("require-auth needs auth-user/auth-pass")
	}

	cfg := smtp.ServerConfig{
		Hostname:       "localhost",
		Timeout:        *timeout,
		MaxMessageSize: *maxMessage,
		MaxRecipients:  *maxRecipients,
		Handler:        &discardHandler{},
		RequireAuth:    *requireAuth,
	}

	if *tlsCert != "" {
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			return err
		}

		cfg.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{cert},
		}
	}

	if *authUser != "" {
		cfg.Authenticator = smtp.AuthenticatorFunc(func(_ context.Context, _, username, password string) error {
			if username == *authUser && password == *authPass {
				return nil
			}

			return errors.New("invalid credentials")
		})
	}

	srv := smtp.NewServer(cfg)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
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
