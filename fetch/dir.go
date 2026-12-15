package fetch

import (
	"io"
	"os"
	"path/filepath"
)

type DirFetcher struct {
	BaseDir string
}

func NewDirFetcher(baseDir string) DirFetcher {
	return DirFetcher{BaseDir: baseDir}
}

func (d DirFetcher) Fetch(relPath string) (io.ReadCloser, error) {
	return os.Open(filepath.Join(d.BaseDir, relPath))
}
