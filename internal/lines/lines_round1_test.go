package lines

import (
	"bytes"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
)

func TestBoundedRead(t *testing.T) {
	var diagnostics bytes.Buffer
	var got []string
	long := strings.Repeat("private", 500)
	data := "first\n12345\r\n\n123456\n" + long + "tail\r\nlast"
	err := Read(iotest.OneByteReader(strings.NewReader(data)), 5, &diagnostics, func(line []byte) error {
		got = append(got, string(line))
		return nil
	})
	if err != nil || !slices.Equal(got, []string{"first", "12345", "", "last"}) {
		t.Fatalf("unexpected records %q, err=%v", got, err)
	}
	if !strings.Contains(diagnostics.String(), "total=2") || strings.Contains(diagnostics.String(), "private") || strings.Contains(diagnostics.String(), "123456") {
		t.Fatal("expected counts only")
	}
	if err := Read(strings.NewReader(long), 5, nil, func([]byte) error {
		t.Fatal("visited partial oversized record")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
}

func TestReadPropagatesErrors(t *testing.T) {
	want := errors.New("reader failed")
	for _, tail := range []string{"part", strings.Repeat("x", 300)} {
		input := io.MultiReader(strings.NewReader("one\n"+tail), iotest.ErrReader(want))
		count := 0
		err := Read(input, 5, nil, func([]byte) error { count++; return nil })
		if !errors.Is(err, want) || count != 1 {
			t.Fatalf("count=%d error=%v", count, err)
		}
	}
	count := 0
	err := Read(strings.NewReader("a\nb\n"), 5, nil, func([]byte) error {
		count++
		return io.ErrClosedPipe
	})
	if !errors.Is(err, io.ErrClosedPipe) || count != 1 {
		t.Fatal("visitor failure ignored")
	}
}
