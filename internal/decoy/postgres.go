package decoy

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"
)

const (
	sslRequest = 80877103
	gssRequest = 80877104
)

func (s Service) servePostgres(ctx context.Context, ln net.Listener, tc *tls.Config) error {
	var active sync.WaitGroup
	defer active.Wait()
	slots := make(chan struct{}, 64)
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			active.Go(func() {
				defer func() { <-slots }()
				defer c.Close()
				deadline := time.Now().Add(5 * time.Second)
				client, cancel := context.WithDeadline(ctx, deadline)
				defer cancel()
				if c.SetDeadline(deadline) != nil {
					return
				}
				stop := context.AfterFunc(client, func() { c.Close() })
				defer stop()
				s.postgresContext(client, c, tc)
			})
		default:
			c.Close()
		}
	}
}

func startup(c io.Reader) (uint32, []byte, error) {
	var header [8]byte
	if _, err := io.ReadFull(c, header[:]); err != nil {
		return 0, nil, err
	}
	size := binary.BigEndian.Uint32(header[:4])
	if size < 8 || size > 10000 {
		return 0, nil, errors.New("invalid startup packet size")
	}
	body := make([]byte, size-8)
	_, err := io.ReadFull(c, body)
	return binary.BigEndian.Uint32(header[4:]), body, err
}

func username(body []byte) string {
	if len(body) < 2 || body[len(body)-1] != 0 || body[len(body)-2] != 0 {
		return ""
	}
	params := bytes.Split(body[:len(body)-2], []byte{0})
	if len(params)%2 != 0 {
		return ""
	}
	user := ""
	for i := 0; i < len(params); i += 2 {
		if len(params[i]) == 0 {
			return ""
		}
		if string(params[i]) == "user" {
			if user != "" || len(params[i+1]) == 0 {
				return ""
			}
			user = string(params[i+1])
		}
	}
	return user
}

// Negotiate only enough of PostgreSQL v3 to identify the synthetic role.
// Always return ErrorResponse. Never request a password, issue an auth
// challenge, proxy to a database, or read a second authentication packet.
func (s Service) postgres(c net.Conn, tc *tls.Config) {
	s.postgresContext(context.Background(), c, tc)
}
func (s Service) postgresContext(ctx context.Context, c net.Conn, tc *tls.Config) {
	encrypted := false
	for range 3 {
		code, body, err := startup(c)
		if err != nil {
			return
		}
		switch {
		case (code == sslRequest || code == gssRequest) && len(body) == 0 && !encrypted:
			if code == gssRequest || tc == nil {
				if _, err = c.Write([]byte("N")); err != nil {
					return
				}
			} else {
				if _, err = c.Write([]byte("S")); err != nil {
					return
				}
				c = tls.Server(c, tc)
				encrypted = true
			}
			continue
		case code>>16 == 3 && (tc == nil || encrypted):
			user := username(body)
			if user != "" {
				if err = s.observe(ctx, c.RemoteAddr().String(), time.Time{}, credential{"postgres_startup", user}); err != nil && s.Diagnostics != nil {
					fmt.Fprintln(s.Diagnostics, "could not persist PostgreSQL detection")
				}
			}
		}
		msg := []byte("SFATAL\x00C28000\x00Mconnection rejected\x00\x00")
		packet := binary.BigEndian.AppendUint32([]byte{'E'}, uint32(len(msg)+4))
		_, _ = c.Write(append(packet, msg...))
		return
	}
}
