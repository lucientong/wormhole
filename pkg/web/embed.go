// Package web provides embedded static resources for the Inspector Web UI.
package web

import (
	"bytes"
	"embed"
	"io/fs"
	"net/http"
	"time"
)

//go:embed all:dist
var distFS embed.FS

//go:embed fallback.html
var fallbackIndexHTML []byte

// FS returns the embedded filesystem containing the web UI assets.
// If the frontend assets have not been built into pkg/web/dist (e.g. when
// running `go test` or `go install` without Node.js), it falls back to a
// built-in lightweight HTML Inspector UI so the binary works out of the box.
func FS() fs.FS {
	subFS, err := fs.Sub(distFS, "dist")
	if err == nil {
		if f, openErr := subFS.Open(indexHTML); openErr == nil {
			_ = f.Close()
			return subFS
		}
	}
	return fallbackFS{}
}

// Handler returns an http.Handler that serves the embedded web UI.
func Handler() http.Handler {
	return http.FileServer(http.FS(FS()))
}

// HandlerWithPrefix returns an http.Handler that serves the embedded web UI
// with the given URL prefix stripped.
func HandlerWithPrefix(prefix string) http.Handler {
	return http.StripPrefix(prefix, Handler())
}

// fallbackFS serves the embedded fallback.html as index.html when dist/ has
// not been populated by the Vite build.
type fallbackFS struct{}

func (fallbackFS) Open(name string) (fs.File, error) {
	if name == "." || name == "" {
		return &fallbackDir{}, nil
	}
	if name == indexHTML {
		return &fallbackFile{reader: bytes.NewReader(fallbackIndexHTML)}, nil
	}
	return nil, fs.ErrNotExist
}

type fallbackFile struct {
	reader *bytes.Reader
}

func (f *fallbackFile) Stat() (fs.FileInfo, error) {
	return fallbackFileInfo{name: indexHTML, size: int64(len(fallbackIndexHTML))}, nil
}
func (f *fallbackFile) Read(p []byte) (int, error) { return f.reader.Read(p) }
func (f *fallbackFile) Seek(offset int64, whence int) (int64, error) {
	return f.reader.Seek(offset, whence)
}
func (f *fallbackFile) Close() error { return nil }

type fallbackDir struct{}

func (*fallbackDir) Stat() (fs.FileInfo, error) { return fallbackFileInfo{name: ".", isDir: true}, nil }
func (*fallbackDir) Read([]byte) (int, error)   { return 0, fs.ErrInvalid }
func (*fallbackDir) Close() error               { return nil }

type fallbackFileInfo struct {
	name  string
	size  int64
	isDir bool
}

func (fi fallbackFileInfo) Name() string { return fi.name }
func (fi fallbackFileInfo) Size() int64  { return fi.size }
func (fi fallbackFileInfo) Mode() fs.FileMode {
	if fi.isDir {
		return fs.ModeDir | 0o555
	}
	return 0o444
}
func (fi fallbackFileInfo) ModTime() time.Time { return time.Time{} }
func (fi fallbackFileInfo) IsDir() bool        { return fi.isDir }
func (fi fallbackFileInfo) Sys() interface{}   { return nil }
