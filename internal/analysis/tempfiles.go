package analysis

import (
	"os"
	"sync"
)

// Archive entries (libapp.so, nested APKs) are extracted into the system temp
// directory and deleted by their owner's Close or deferred cleanup. A process
// killed by SIGINT/SIGTERM runs no defers, so every live extraction is also
// recorded here and the CLI removes what is left from its signal handler.
var liveTempFiles = struct {
	mu    sync.Mutex
	paths map[string]struct{}
}{paths: map[string]struct{}{}}

// TrackTempFile records path as a temporary file that must not outlive the
// process. Remove it with RemoveTempFile once it is no longer needed.
func TrackTempFile(path string) {
	liveTempFiles.mu.Lock()
	liveTempFiles.paths[path] = struct{}{}
	liveTempFiles.mu.Unlock()
}

// RemoveTempFile deletes a tracked temporary file and forgets it.
func RemoveTempFile(path string) error {
	liveTempFiles.mu.Lock()
	delete(liveTempFiles.paths, path)
	liveTempFiles.mu.Unlock()
	return os.Remove(path)
}

// RemoveLiveTempFiles deletes every temporary file that is still tracked. It
// is meant for an interrupt handler that is about to end the process.
func RemoveLiveTempFiles() {
	liveTempFiles.mu.Lock()
	paths := make([]string, 0, len(liveTempFiles.paths))
	for p := range liveTempFiles.paths {
		paths = append(paths, p)
	}
	liveTempFiles.paths = map[string]struct{}{}
	liveTempFiles.mu.Unlock()
	for _, p := range paths {
		_ = os.Remove(p)
	}
}
