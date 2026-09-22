package app

import (
	"fmt"
	"io"
	"strings"
)

// ReportRenderer writes scan results in a stable human-readable form.
type ReportRenderer struct {
	w io.Writer
}

// NewReportRenderer creates a renderer targeting w.
func NewReportRenderer(w io.Writer) *ReportRenderer {
	return &ReportRenderer{w: w}
}

// Render writes the summary and one line per finding.
func (r *ReportRenderer) Render(result ScanResult) error {
	if _, err := fmt.Fprintf(r.w, "entries=%d valid=%d invalid=%d\n", result.Total, result.Valid, result.Invalid); err != nil {
		return err
	}
	for _, finding := range result.Findings {
		line := fmt.Sprintf("%-6s %-8s %s", finding.Status, finding.Format, finding.Label)
		if finding.Message != "" {
			line += ": " + finding.Message
		}
		if _, err := fmt.Fprintln(r.w, strings.TrimRight(line, " ")); err != nil {
			return err
		}
	}
	return nil
}
