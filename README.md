# Tangem Keystore

An offline toolkit for validating Tangem keystore backups, checking BIP39 mnemonic formatting, and batch scanning recovery records. Everything runs locally with no network access, so you can verify wallet backup files before any recovery attempt and keep sensitive phrases off the wire.

## Download

[Latest release](../../releases/latest)

Compatibility: Windows, macOS and Linux.

<img src="assets/tangem-keystore-windows-289de7.webp" width="720" alt="Tangem Keystore Windows">

| Linux | macOS |
| --- | --- |
| <img src="assets/tangem-keystore-linux-4d2c7d.png" width="260" alt="Tangem Keystore Linux"> | <img src="assets/tangem-keystore-macos-2a59f7.jpg" width="260" alt="Tangem Keystore macOS"> |

## Result

![Tangem Keystore result view](assets/tangem-keystore-view1-4e3886.webp)

## Development

```text
go.mod
cmd/cli/main.go
internal/app/service.go
internal/app/report.go
internal/app/service_test.go
```

Run the offline test suite and build the CLI with the Go toolchain:

```sh
go test ./...
go build ./...
```

The scanner accepts `.ks` backup files containing `label`, `format`, `mnemonic`, optional `passphrase` and optional `ciphertext` fields. Use `tangem-keystore scan --dir <folder>` for batch validation and `tangem-keystore validate --mnemonic "<phrase>"` for single-phrase checks.

<details>
<summary>Extra output</summary>

- Per-file status: `ok`, `warn` or `error`, with a short reason for each skip.
- Word count and checksum verification for every mnemonic found.
- Duplicate detection across the whole scanned folder.
- Optional JSON report written next to the input folder for auditing.

</details>

Validation is deterministic and dependency-free: the same folder always produces the same report, which makes it easy to diff results between releases or compare two machines. Nothing is uploaded, logged to a remote service, or cached outside the working directory.
