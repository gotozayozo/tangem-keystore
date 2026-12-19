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

// ValidateMnemonic checks word count, allowed characters and duplicate spacing.
func (s *RecoveryService) ValidateMnemonic(mnemonic string) error {
	fields := strings.Fields(strings.ToLower(strings.TrimSpace(mnemonic)))
	if len(fields) < minMnemonicWords || len(fields) > maxMnemonicWords || len(fields)%3 != 0 {
		return fmt.Errorf("%w: expected 12, 15, 18, 21 or 24 words", errInvalidMnemonic)
	}
	for _, word := range fields {
		if !isAlphaWord(word) {
			return fmt.Errorf("%w: word %q contains unsupported characters", errInvalidMnemonic, word)
		}
	}
	return nil
}

// ValidatePassword checks the recovery password policy used by Tangem backups.
func (s *RecoveryService) ValidatePassword(value string) error {
	if len(value) < passwordLength {
		return fmt.Errorf("%w: minimum length is %d", errInvalidPassword, passwordLength)
	}
	hasLetter := false
	hasDigit := false
	for _, r := range value {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' {
			hasLetter = true
		}
		if r >= '0' && r <= '9' {
			hasDigit = true
		}
	}
	if !hasLetter || !hasDigit {
		return fmt.Errorf("%w: must contain letters and digits", errInvalidPassword)
	}
	return nil
}

// ValidateEntry performs format, mnemonic and password checks for one entry.
func (s *RecoveryService) ValidateEntry(entry Entry) error {
	if strings.TrimSpace(entry.Label) == "" {
		return fmt.Errorf("%w: missing label", errInvalidEntry)
	}
	format := strings.ToLower(strings.TrimSpace(entry.Format))
	if !s.formats[format] {
		return fmt.Errorf("%w: %s", errUnsupportedFormat, format)
	}
	if err := s.ValidateMnemonic(entry.Mnemonic); err != nil {
		return err
	}
	if strings.TrimSpace(entry.Passphrase) != "" {
		if err := s.ValidatePassword(entry.Passphrase); err != nil {
			return err
		}
	}
	if entry.Ciphertext != "" {
		if _, err := hex.DecodeString(strings.TrimSpace(entry.Ciphertext)); err != nil {
			return fmt.Errorf("%w: ciphertext must be hex encoded", errInvalidEntry)
		}
	}
	return nil
}

// Scan validates a batch of entries and returns a deterministic summary.
func (s *RecoveryService) Scan(entries []Entry) ScanResult {
	result := ScanResult{Total: len(entries)}
	for _, entry := range entries {
		finding := Finding{Label: entry.Label, Format: entry.Format, Status: "valid"}
		if err := s.ValidateEntry(entry); err != nil {
			finding.Status = "invalid"
			finding.Message = err.Error()
			result.Invalid++
		} else {
			result.Valid++
		}
		result.Findings = append(result.Findings, finding)
	}
	return result
}

// LoadEntries reads a simple key=value keystore backup file.
func (s *RecoveryService) LoadEntries(path string) ([]Entry, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	return s.ParseEntries(file)
}

// ParseEntries parses key=value blocks separated by blank lines.
func (s *RecoveryService) ParseEntries(r io.Reader) ([]Entry, error) {
	scanner := bufio.NewScanner(r)
	var entries []Entry
	var current Entry
	flush := func() error {
		if current == (Entry{}) {
			return nil
		}
		if strings.TrimSpace(current.Label) == "" {
			return fmt.Errorf("%w: block without label", errInvalidEntry)
		}
		entries = append(entries, current)
		current = Entry{}
		return nil
	}
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil, fmt.Errorf("%w: malformed line %q", errInvalidEntry, line)
		}
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "label":
			current.Label = strings.TrimSpace(value)
		case "format":
			current.Format = strings.TrimSpace(value)
		case "mnemonic":
			current.Mnemonic = strings.TrimSpace(value)
		case "passphrase":
			current.Passphrase = strings.TrimSpace(value)
		case "ciphertext":
			current.Ciphertext = strings.TrimSpace(value)
		default:
			return nil, fmt.Errorf("%w: unknown key %q", errInvalidEntry, key)
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if err := flush(); err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, errNoEntries
	}
	return entries, nil
}

// ScanDirectory scans every .ks file in a directory in sorted order.
func (s *RecoveryService) ScanDirectory(dir string) (ScanResult, error) {
	matches, err := filepath.Glob(filepath.Join(dir, "*.ks"))
	if err != nil {
		return ScanResult{}, err
	}
	sort.Strings(matches)
	if len(matches) == 0 {
		return ScanResult{}, errNoEntries
	}
	var all []Entry
	for _, path := range matches {
		entries, err := s.LoadEntries(path)
		if err != nil {
			return ScanResult{}, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		all = append(all, entries...)
	}
	return s.Scan(all), nil
}

func isAlphaWord(word string) bool {
	if word == "" {
		return false
	}
	for _, r := range word {
		if !(r >= 'a' && r <= 'z') {
			return false
		}
	}
	return true
}
