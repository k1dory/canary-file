package decoy

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"testing"
)

type droppedRequest struct{ cancel context.CancelFunc }

func (body droppedRequest) Read([]byte) (int, error) { body.cancel(); return 0, io.ErrUnexpectedEOF }

// An aborted body must not discard a decoy already seen in the headers.
func TestHeaderPersistsAfterClientDisconnect(t *testing.T) {
	s, _, fields, events := newFixture(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req := httptest.NewRequestWithContext(ctx, "POST", "/login", droppedRequest{cancel})
	req.Header.Set("X-API-Key", fields["API_TOKEN"])
	s.Handler().ServeHTTP(httptest.NewRecorder(), req)
	if ctx.Err() == nil || !strings.Contains(events.String(), "http.api_token") {
		t.Error("header observation lost")
	}
	stats, err := s.DB.Stats()
	if err != nil || stats.Events != 1 {
		t.Error("expected one durable detection", err)
	}
}
