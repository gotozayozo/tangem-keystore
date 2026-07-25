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
