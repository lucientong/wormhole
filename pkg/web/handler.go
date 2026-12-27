package web

import (
	"bytes"
	"io"
	"io/fs"
	"net/http"
	"strings"
)

// indexHTML is the canonical SPA entry-point filename served for "/" and as
// the fallback for unknown client-side routes.
const indexHTML = "index.html"

// contentTypeJPEG is the MIME type shared by both .jpg and .jpeg extensions.
const contentTypeJPEG = "image/jpeg"

// ServerConfig holds configuration for the web server.
type ServerConfig struct {
	// APIHandler handles /api/* routes.
	APIHandler http.Handler
	// FallbackToIndex enables SPA routing (returns index.html for unknown routes).
	FallbackToIndex bool
}

// NewServer creates a new HTTP handler that serves both the web UI and API.
func NewServer(config ServerConfig) http.Handler {
	webFS := FS()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path

		// Route API requests to the API handler.
		if strings.HasPrefix(path, "/api/") {
			if config.APIHandler != nil {
				config.APIHandler.ServeHTTP(w, r)
				return
			}
			http.NotFound(w, r)
			return
		}

		// Try to serve static file.
		if serveFile(w, r, webFS, path) {
			return
		}

		// SPA fallback: serve index.html for unknown routes.
		if config.FallbackToIndex {
			if serveFile(w, r, webFS, "/"+indexHTML) {
				return
			}
		}

		http.NotFound(w, r)
	})
}

// serveFile attempts to serve a file from the filesystem.
func serveFile(w http.ResponseWriter, r *http.Request, fsys fs.FS, path string) bool {
	// Clean the path.
	if path == "/" {
		path = indexHTML
	} else {
		path = strings.TrimPrefix(path, "/")
	}

	// Try to open the file.
	f, err := fsys.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	// Get file info.
	stat, err := f.Stat()
	if err != nil {
		return false
	}
	if stat.IsDir() {
		// If it's a directory, try index.html.
		trimmed := strings.TrimSuffix(path, "/")
		indexPath := indexHTML
		if trimmed != "" && trimmed != "." {
			indexPath = trimmed + "/" + indexHTML
		}
		f2, err := fsys.Open(indexPath)
		if err != nil {
			return false
		}
		defer f2.Close()
		stat, err = f2.Stat()
		if err != nil {
			return false
		}
		path = indexPath
		f = f2
	}

	// Set content type based on extension.
	contentType := getContentType(path)
	if contentType != "" {
		w.Header().Set("Content-Type", contentType)
	}

	// Serve the file.
	rs, ok := f.(readSeeker)
	if !ok {
		// Fallback: read all and write directly.
		data, readErr := io.ReadAll(f)
		if readErr != nil {
			return false
		}
		http.ServeContent(w, r, stat.Name(), stat.ModTime(), bytes.NewReader(data))
		return true
	}
	http.ServeContent(w, r, stat.Name(), stat.ModTime(), rs)
	return true
}

type readSeeker interface {
	Read(p []byte) (n int, err error)
	Seek(offset int64, whence int) (int64, error)
}

var contentTypes = map[string]string{
	"html":  "text/html; charset=utf-8",
	"css":   "text/css; charset=utf-8",
	"js":    "application/javascript; charset=utf-8",
	"mjs":   "application/javascript; charset=utf-8",
	"json":  "application/json; charset=utf-8",
	"map":   "application/json; charset=utf-8",
	"txt":   "text/plain; charset=utf-8",
	"xml":   "application/xml; charset=utf-8",
	"wasm":  "application/wasm",
	"png":   "image/png",
	"jpg":   contentTypeJPEG,
	"jpeg":  contentTypeJPEG,
	"gif":   "image/gif",
	"webp":  "image/webp",
	"svg":   "image/svg+xml",
	"ico":   "image/x-icon",
	"woff":  "font/woff",
	"woff2": "font/woff2",
	"ttf":   "font/ttf",
}

// getContentType returns the content type for a file based on its extension.
func getContentType(path string) string {
	idx := strings.LastIndex(path, ".")
	if idx < 0 || idx == len(path)-1 {
		return ""
	}
	ext := strings.ToLower(path[idx+1:])
	return contentTypes[ext]
}
