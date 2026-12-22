// Command smtp-client is a development-only SMTP example built on the
// reusable smtp.Client library. It sends one plaintext test message to the
// local example server, collects no credentials, and is not a production mail
// submission agent.
package main

import (
	"context"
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
	flag.Parse()

	if *timeout <= 0 {
		return errors.New("timeout must be positive")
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
