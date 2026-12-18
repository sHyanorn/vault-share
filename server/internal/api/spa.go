package api

import (
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"
)

// spaHandler serves the built frontend. Paths that do not name a file fall
// back to index.html so the client-side router can handle them, for example
// /f/{id}; paths under /dl/ find nothing. Directories are never listed.
type spaHandler struct {
	fsys  fs.FS
	files http.Handler
}

func newSPAHandler(dir string) (*spaHandler, error) {
	// os.Root refuses every name that escapes dir, symlinks included.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("web dir: %w", err)
	}
	fsys := root.FS()
	if _, err := fs.Stat(fsys, "index.html"); err != nil {
		return nil, fmt.Errorf("web dir: %w", err)
	}
	return &spaHandler{fsys: fsys, files: http.FileServerFS(fsys)}, nil
}

func (h *spaHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Unhashed files and index.html may change on every deploy.
	w.Header().Set("Cache-Control", "no-cache")

	// A traversal attempt fails the Stat and falls through to index.html.
	name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
	// The service worker answers /dl/ (D015). A request for it that reaches
	// the server, such as a retry from the browser's list of downloads, must
	// not be saved as a file holding the index.
	if strings.HasPrefix(name, "dl/") {
		http.NotFound(w, r)
		return
	}
	if name != "" && name != "index.html" {
		if info, err := fs.Stat(h.fsys, name); err == nil && !info.IsDir() {
			if strings.HasPrefix(name, "assets/") {
				// Vite names bundled assets by content hash.
				w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
			}
			h.files.ServeHTTP(w, r)
			return
		}
	}
	http.ServeFileFS(w, r, h.fsys, "index.html")
}
