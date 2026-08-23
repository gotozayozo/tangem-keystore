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
	input := "label=wallet-one\nformat=tangem\nmnemonic=" + sampleMnemonic + "\n\nlabel=wallet-two\nformat=json\nmnemonic=" + sampleMnemonic + "\npassphrase=recover2024\n"
	entries, err := service.ParseEntries(strings.NewReader(input))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(entries) != 2 || entries[1].Passphrase != "recover2024" {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	var out strings.Builder
	if err := NewReportRenderer(&out).Render(service.Scan(entries)); err != nil {
		t.Fatalf("render failed: %v", err)
	}
	if !strings.Contains(out.String(), "entries=2 valid=2 invalid=0") {
		t.Fatalf("unexpected report: %s", out.String())
	}
}
