package analysis

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

// FindPython locates a python3 binary that can import idapro.
// Search order: explicit flag, PATH candidates, conda base, IDA bundled.
func FindPython(explicit string) (string, error) {
	if explicit != "" {
		if _, err := os.Stat(explicit); err == nil {
			return explicit, nil
		}
		return "", fmt.Errorf("python not found at %s", explicit)
	}

	// Candidates: PATH first, then conda base, then common IDA-adjacent locations.
	var candidates []string

	// PATH lookup.
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			candidates = append(candidates, p)
		}
	}

	// Conda base environment.
	condaPaths := []string{
		"/opt/homebrew/Caskroom/miniconda/base/bin/python3",
	}
	if homeDir, err := os.UserHomeDir(); err == nil && homeDir != "" {
		condaPaths = append(condaPaths,
			filepath.Join(homeDir, "miniconda3", "bin", "python3"),
			filepath.Join(homeDir, "anaconda3", "bin", "python3"),
		)
	}
	if condaPrefix := os.Getenv("CONDA_PREFIX"); condaPrefix != "" {
		condaPaths = append(condaPaths, filepath.Join(condaPrefix, "bin", "python3"))
	}
	candidates = append(candidates, condaPaths...)

	// Test each candidate for idapro importability.
	for _, p := range candidates {
		if _, err := os.Stat(p); err != nil {
			continue
		}
		_, err := exec.Command(p, "-c", "import idapro").CombinedOutput()
		if err == nil {
			return p, nil
		}
	}

	return "", fmt.Errorf(`no python3 with idapro found

Install idapro into your Python:
  pip3 install /Applications/IDA*/Contents/MacOS/idalib/python
  python3 /Applications/IDA*/Contents/MacOS/idalib/python/py-activate-idalib.py -d /Applications/IDA*/Contents/MacOS

Or specify a python that has it:
  aotopsy ida <libapp.so> --python /path/to/python3`)
}

// FindIDAScript locates ida_scripts/aotopsy_apply.py.
// If explicit is provided and non-empty, only that file (or aotopsy_apply.py
// inside that directory) is checked; otherwise trusted installation locations
// (~/.aotopsy and next to the executable) are searched without falling back to
// an untrusted CWD.
func FindIDAScript(explicit ...string) (string, error) {
	regularFile := func(p string) (string, bool) {
		abs, err := filepath.Abs(p)
		if err != nil {
			return "", false
		}
		st, err := os.Stat(abs)
		if err != nil {
			return "", false
		}
		if st.IsDir() {
			candidate := filepath.Join(abs, "aotopsy_apply.py")
			if cst, err := os.Stat(candidate); err == nil && cst.Mode().IsRegular() {
				return candidate, true
			}
			return "", false
		}
		if !st.Mode().IsRegular() {
			return "", false
		}
		return abs, true
	}

	if len(explicit) > 0 && explicit[0] != "" {
		if abs, ok := regularFile(explicit[0]); ok {
			return abs, nil
		}
		return "", fmt.Errorf("explicit --scripts path %q is not an IDA script file or directory containing aotopsy_apply.py", explicit[0])
	}

	var candidates []string
	if homeDir, err := os.UserHomeDir(); err == nil && homeDir != "" {
		candidates = append(candidates,
			filepath.Join(homeDir, ".aotopsy", "ida_scripts", "aotopsy_apply.py"),
			filepath.Join(homeDir, ".aotopsy", "aotopsy_apply.py"),
		)
	}
	if exe, err := os.Executable(); err == nil && exe != "" {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "ida_scripts", "aotopsy_apply.py"),
			filepath.Join(exeDir, "..", "ida_scripts", "aotopsy_apply.py"),
		)
	}

	for _, c := range candidates {
		if abs, ok := regularFile(c); ok {
			return abs, nil
		}
	}

	return "", fmt.Errorf("cannot find ida_scripts/aotopsy_apply.py; install with 'make install' or pass --scripts /path/to/ida_scripts")
}
