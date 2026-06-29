package app

import (
	"fmt"
	"io"
	"strings"
)

// ReportRenderer writes scan results in a stable human-readable form.
type ReportRenderer struct {
