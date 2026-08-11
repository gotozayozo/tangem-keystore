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
