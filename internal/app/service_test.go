package app

import (
	"strings"
	"testing"
)

const sampleMnemonic = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima"

func TestScanValidAndInvalidEntries(t *testing.T) {
	service := NewRecoveryService()
	result := service.Scan([]Entry{
		{Label: "backup-a", Format: "tangem", Mnemonic: sampleMnemonic, Passphrase: "recover2024"},
		{Label: "backup-b", Format: "bip39", Mnemonic: "too short"},
		{Label: "backup-c", Format: "json", Mnemonic: sampleMnemonic, Ciphertext: "deadbeef"},
	})
	if result.Total != 3 || result.Valid != 2 || result.Invalid != 1 {
		t.Fatalf("unexpected totals: %+v", result)
	}
	if result.Findings[1].Status != "invalid" || !strings.Contains(result.Findings[1].Message, "invalid mnemonic") {
		t.Fatalf("expected invalid mnemonic finding, got %+v", result.Findings[1])
	}
}

func TestParseEntriesAndRenderReport(t *testing.T) {
	service := NewRecoveryService()
