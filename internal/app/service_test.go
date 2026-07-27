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
