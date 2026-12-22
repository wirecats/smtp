// Command smtp-client is a development-only SMTP example built on the
// reusable smtp.Client library. It sends one plaintext test message to the
// local example server, collects no credentials, and is not a production mail
// submission agent.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"time"

	"github.com/wirecats/smtp"
)

type exampleClient struct {
	client *smtp.Client
}

func (c *exampleClient) close() {
	if err := c.client.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		log.Printf("smtp-client: close connection: %v", err)
	}
}

func (c *exampleClient) printReply() {
	reply := c.client.LastReply()
	fmt.Printf("server: %d", reply.Code)
	if len(reply.Lines) > 0 {
		for i := range reply.Lines {
			if i == 0 {
				fmt.Printf(" %s", reply.Lines[i].Text)
			} else {
				fmt.Printf(" | %s", reply.Lines[i].Text)
			}
		}
	} else {
		fmt.Printf(" %s", reply.Text)
	}

	fmt.Println()
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:2525", "server address")
	from := flag.String("from", "sender@example.com", "reverse-path mailbox")
	to := flag.String("to", "recipient@example.com", "comma-separated recipient mailboxes")
	subject := flag.String("subject", "SMTP example message", "Subject header value")
	body := flag.String("body", "Hello from the smtp development client.\r\nThis is a plaintext test message.", "message body text")
	ehlo := flag.String("ehlo", "localhost", "domain argument for EHLO")
	timeout := flag.Duration("timeout", 10*time.Second, "per-operation network deadline")
	startTLS := flag.Bool("starttls", false, "upgrade the session with STARTTLS")
	tlsCA := flag.String("tls-ca", "", "optional PEM CA bundle for STARTTLS verification")
	tlsName := flag.String("tls-server-name", "", "optional TLS server name override")
	authMech := flag.String("auth", "PLAIN", "SASL mechanism for AUTH (PLAIN or LOGIN)")
	authUser := flag.String("auth-user", "", "SASL username (enables AUTH when set)")
	authPass := flag.String("auth-pass", "", "SASL password")
	flag.Parse()

	if *timeout <= 0 {
		return errors.New("timeout must be positive")
	}

	if (*tlsCA != "" || *tlsName != "") && !*startTLS {
		return errors.New("tls-ca and tls-server-name require -starttls")
	}

	recipients := strings.Split(*to, ",")
	cleanRecipients := recipients[:0]
	for _, recipient := range recipients {
		recipient = strings.TrimSpace(recipient)
		if recipient == "" {
			continue
		}

		cleanRecipients = append(cleanRecipients, recipient)
	}

	if len(cleanRecipients) == 0 {
		return errors.New("at least one recipient is required")
	}

	recipients = cleanRecipients

	dialer := net.Dialer{Timeout: *timeout}
	conn, err := dialer.DialContext(context.Background(), "tcp", *addr)
	if err != nil {
		return err
	}

	ec := &exampleClient{client: smtp.NewClient(conn, smtp.ClientConfig{
		LocalName: *ehlo,
		Timeout:   *timeout,
	})}
	defer ec.close()

	msg := &smtp.Message{
		From:       *from,
		Recipients: recipients,
		Subject:    *subject,
		Body:       []byte(*body),
	}

	err = ec.client.ReadGreeting()
	if err != nil {
		return err
	}
	ec.printReply()

	err = ec.client.Ehlo("")
	if err != nil {
		return err
	}
	ec.printReply()

	if *startTLS {
		if !ec.client.Supports("STARTTLS") {
			return errors.New("server did not advertise STARTTLS")
		}

		host, _, splitErr := net.SplitHostPort(*addr)
		if splitErr != nil {
			host = *addr
		}

		if *tlsName != "" {
			host = *tlsName
		}

		tlsCfg := &tls.Config{
			MinVersion: tls.VersionTLS12,
			ServerName: host,
		}

		if *tlsCA != "" {
			pem, readErr := os.ReadFile(*tlsCA)
			if readErr != nil {
				return readErr
			}

			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return errors.New("failed to parse CA bundle")
			}

			tlsCfg.RootCAs = pool
		}

		if startTLSErr := ec.client.StartTLS(tlsCfg); startTLSErr != nil {
			return startTLSErr
		}

		if ehloErr := ec.client.Ehlo(""); ehloErr != nil {
			return ehloErr
		}
		ec.printReply()
	}

	if *authUser != "" {
		if authErr := ec.client.Auth(*authMech, *authUser, *authPass); authErr != nil {
			return authErr
		}
		ec.printReply()
	}

	err = ec.client.SendMessage(msg)
	if err != nil {
		return err
	}
	ec.printReply()

	err = ec.client.Quit()
	if err != nil {
		return err
	}
	ec.printReply()

	return nil
}

func main() {
	if err := run(); err != nil {
		log.Print(err)
		os.Exit(1)
	}
}
