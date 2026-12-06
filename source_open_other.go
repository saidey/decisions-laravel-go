//go:build !unix

package decisions

import "os"

func openSource(path string) (*os.File, error) { return os.Open(path) }
