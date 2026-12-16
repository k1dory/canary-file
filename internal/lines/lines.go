// Package lines reads bounded records from a continuous log stream.
package lines

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
)

// Read passes each line without LF or CRLF to visit. Its bytes are valid only
// during the call. An oversized line is discarded through the next newline.
func Read(input io.Reader, limit int, diagnostics io.Writer, visit func([]byte) error) error {
	if limit <= 0 {
		return errors.New("line limit must be positive")
	}
	r := bufio.NewReaderSize(input, limit+2) // allow the full payload plus CRLF
	skipped := 0
	for {
		line, err := r.ReadSlice('\n')
		if err == io.EOF && len(line) == 0 {
			return nil
		}
		line = bytes.TrimSuffix(bytes.TrimSuffix(line, []byte("\n")), []byte("\r"))
		if err == bufio.ErrBufferFull || len(line) > limit {
			for err == bufio.ErrBufferFull {
				_, err = r.ReadSlice('\n')
			}
			skipped++
			if diagnostics != nil {
				fmt.Fprintf(diagnostics, "skipped oversized input line (total=%d)\n", skipped)
			}
		} else if err == nil || err == io.EOF {
			if visitErr := visit(line); visitErr != nil {
				return visitErr
			}
		}
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
	}
}
