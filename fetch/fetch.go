package fetch

import "io"

type Fetcher interface {
	Fetch(relPath string) (io.ReadCloser, error)
}
