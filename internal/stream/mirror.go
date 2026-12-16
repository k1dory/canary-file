// Package stream provides a best-effort JSON mirror of durable records.
// A slow consumer must never hold a transaction or the fanotify loop.
package stream

import (
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

const (
	capacity     = 256
	waitForFlush = 500 * time.Millisecond
)

type Mirror struct {
	queue   chan []byte
	done    chan struct{}
	mu      sync.RWMutex
	closed  bool
	dropped atomic.Uint64
	failed  atomic.Bool
}

func New(out, diagnostics io.Writer) *Mirror {
	m := &Mirror{queue: make(chan []byte, capacity), done: make(chan struct{})}
	go m.copyTo(out, diagnostics)
	return m
}

func (m *Mirror) copyTo(out, diagnostics io.Writer) {
	defer close(m.done)
	for data := range m.queue {
		n, err := out.Write(data)
		if err != nil || n != len(data) {
			m.failed.Store(true)
			fmt.Fprintln(diagnostics, "event output unavailable, use events to read the journal")
			return
		}
		if lost := m.dropped.Swap(0); lost > 0 {
			fmt.Fprintf(diagnostics, "event output skipped %d copies, records remain in the journal\n", lost)
		}
	}
}

// Write accepts whole JSON lines, including when a copy has to be dropped.
// The database is the source of truth. No retry may repeat a side effect.
func (m *Mirror) Write(data []byte) (int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if !m.closed && !m.failed.Load() {
		select {
		case m.queue <- append([]byte(nil), data...):
		default:
			m.dropped.Add(1)
		}
	}
	return len(data), nil
}

// Close bounds command shutdown even if the OS is blocking a pipe write.
func (m *Mirror) Close() error {
	m.mu.Lock()
	if !m.closed {
		m.closed = true
		close(m.queue)
	}
	m.mu.Unlock()
	select {
	case <-m.done:
		return nil
	case <-time.After(waitForFlush):
		return fmt.Errorf("event output stalled, records remain in the journal")
	}
}
