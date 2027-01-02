package output

import (
	"fmt"
	"io"

	"github.com/jedib0t/go-pretty/v6/table"
)

func fprintf(w io.Writer, format string, args ...any) error {
	_, err := fmt.Fprintf(w, format, args...)
	return err
}

func fprint(w io.Writer, args ...any) error {
	_, err := fmt.Fprint(w, args...)
	return err
}

func fprintln(w io.Writer, args ...any) error {
	_, err := fmt.Fprintln(w, args...)
	return err
}

func renderTable(t table.Writer, w io.Writer) error {
	var err error
	t.SetOutputMirror(&errWriter{w: w, err: &err})
	t.Render()
	return err
}

func renderMarkdownTable(t table.Writer, w io.Writer) error {
	var err error
	t.SetOutputMirror(&errWriter{w: w, err: &err})
	t.RenderMarkdown()
	return err
}
