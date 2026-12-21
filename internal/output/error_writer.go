package output

import "io"

// errorWriter wraps an io.Writer and records the first error encountered while
// writing. This lets formatting code perform a series of writes and then check
// and return the error once at the end.
type errorWriter struct {
	writer io.Writer
	err    error
}

func (w *errorWriter) Write(p []byte) (int, error) {
	if w.err != nil {
		return 0, w.err
	}

	n, err := w.writer.Write(p)
	if err != nil {
		w.err = err
	}

	return n, err
}
