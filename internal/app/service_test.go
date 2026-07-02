package app

import (
	"strings"
	"testing"
)

const sampleMnemonic = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"

func TestScanValidAndInvalidEntries(t *testing.T) {
