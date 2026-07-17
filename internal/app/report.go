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
