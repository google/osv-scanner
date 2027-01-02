package output

import "io"

type errWriter struct {
	w   io.Writer
	err *error
}

func (e *errWriter) Write(p []byte) (int, error) {
	if *e.err != nil {
		return 0, *e.err
	}
	n, err := e.w.Write(p)
	if err != nil {
		*e.err = err
	}
	return n, err
}
