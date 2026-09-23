package app

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	minMnemonicWords = 12
	maxMnemonicWords = 24
	passwordLength   = 8
)

var (
	errInvalidEntry      = errors.New("invalid keystore entry")
	errInvalidMnemonic   = errors.New("invalid mnemonic format")
	errInvalidPassword   = errors.New("invalid recovery password")
	errNoEntries         = errors.New("no keystore entries found")
	errUnsupportedFormat = errors.New("unsupported keystore format")
)

// Entry represents one wallet backup or keystore record.
type Entry struct {
	Label      string
	Format     string
	Mnemonic   string
	Passphrase string
	Ciphertext string
}

// Finding captures the outcome of validating a single entry.
type Finding struct {
	Label   string
	Format  string
	Status  string
	Message string
}

// ScanResult aggregates findings for a batch of entries.
type ScanResult struct {
	Total    int
	Valid    int
	Invalid  int
	Findings []Finding
}

// RecoveryService validates BIP39-style mnemonics and keystore backups offline.
type RecoveryService struct {
	formats map[string]bool
}

// NewRecoveryService creates a service accepting the supported keystore formats.
func NewRecoveryService() *RecoveryService {
	return &RecoveryService{formats: map[string]bool{
		"tangem": true,
		"bip39":  true,
		"json":   true,
	}}
}

