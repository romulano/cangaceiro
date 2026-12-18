package main

import (
	"io"
	"os"
)

func stderrW() io.Writer { return os.Stderr }
