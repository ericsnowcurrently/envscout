package discovery

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"time"
)

// pyvenvMarker is the identity file a virtualenv writes at its root. Its contents are not
// parsed: a regular file of this name is the whole signal.
const pyvenvMarker = "pyvenv.cfg"

// inspectScopedPrefix is the single decision point for a prefix's kind. Conda is
// authoritative when conda-meta is a real directory, even if its records are invalid.
// Otherwise a virtualenv is identified through a regular,
// non-link pyvenv.cfg. The scope root is the prefix itself; all reads go through it.
func inspectScopedPrefix(ctx context.Context, scope *os.Root, prefix string, readHistory bool) (Environment, bool, []Issue) {
	meta, err := scope.Lstat("conda-meta")
	if err == nil && meta.IsDir() {
		return inspectCondaPrefix(ctx, scope, prefix, readHistory)
	}
	// Absent, file, or symlink conda-meta is not a conda marker. A valid venv wins; with no
	// valid venv, the existing conda issue is kept so the invalid entry stays visible.
	env, valid, issues := inspectVenv(scope, prefix)
	if valid {
		return env, true, nil
	}
	if err == nil {
		return inspectCondaPrefix(ctx, scope, prefix, readHistory)
	}
	if errors.Is(err, fs.ErrNotExist) {
		return env, false, issues
	}
	return Environment{}, false, append(issues, issueFromError(filepath.Join(prefix, "conda-meta"), err))
}

// inspectVenv confirms a venv from a regular pyvenv.cfg. Absence is silent; a symlink or
// other non-regular entry is an issue. The interpreter and installed packages are not
// examined, so a missing bin/python never invalidates the marker.
func inspectVenv(scope *os.Root, prefix string) (Environment, bool, []Issue) {
	var issues []Issue
	markerPath := filepath.Join(prefix, pyvenvMarker)
	info, err := scope.Lstat(pyvenvMarker)
	if errors.Is(err, fs.ErrNotExist) {
		return Environment{}, false, issues
	}
	if err != nil {
		return Environment{}, false, append(issues, issueFromError(markerPath, err))
	}
	if !info.Mode().IsRegular() {
		return Environment{}, false, append(issues, Issue{Path: markerPath, Error: "pyvenv.cfg is not a regular file; links are not followed"})
	}
	exe := getVenvExe(prefix, "")
	env := Environment{Name: filepath.Base(prefix), Path: prefix, Kind: KindVenv, Prefix: prefix, Executable: exe, Modified: venvModified(scope, info)}
	created, err := getFileCreatedTS(scope, pyvenvMarker, info)
	if err != nil {
		issues = append(issues, issueFromError(markerPath, err))
	} else {
		env.Created = created
	}
	return env, true, issues
}

// venvSitePackages matches a venv's site-packages directories on POSIX and Windows.
var venvSitePackages = []string{"lib/python*/site-packages", "lib64/python*/site-packages", "Lib/site-packages"}

// venvModified returns the latest modification time of pyvenv.cfg and the venv's
// site-packages directories. pyvenv.cfg is only written when the venv is created, but a
// directory's time changes whenever an entry is added or removed, so installing,
// upgrading or removing a package updates it. Unreadable locations are skipped.
func venvModified(scope *os.Root, marker os.FileInfo) time.Time {
	modified := marker.ModTime()
	for _, pattern := range venvSitePackages {
		sites, _ := fs.Glob(scope.FS(), pattern)
		for _, site := range sites {
			if info, err := fs.Stat(scope.FS(), site); err == nil && info.ModTime().After(modified) {
				modified = info.ModTime()
			}
		}
	}
	return modified
}

// inspectCondaPrefix confirms a prefix from its conda-meta directory. A prefix is a
// candidate when conda-meta is a real directory holding at least one regular .json entry.
// Record contents are not decoded here; that validation belongs to inventory/lint.
func inspectCondaPrefix(ctx context.Context, scope *os.Root, prefix string, readHistory bool) (Environment, bool, []Issue) {
	var issues []Issue
	metaPath := filepath.Join(prefix, "conda-meta")
	meta, err := scope.Lstat("conda-meta")
	if err != nil {
		return Environment{}, false, append(issues, issueFromError(metaPath, err))
	}
	if !meta.IsDir() {
		return Environment{}, false, append(issues, Issue{Path: metaPath, Error: "conda-meta is not a directory"})
	}
	metaRoot, err := scope.OpenRoot("conda-meta")
	if err != nil {
		return Environment{}, false, append(issues, issueFromError(metaPath, err))
	}
	defer func() { _ = metaRoot.Close() }()

	hasRecord, truncated, err := hasRecordEntry(ctx, metaRoot)
	if err != nil {
		return Environment{}, false, append(issues, issueFromError(metaPath, err))
	}
	if truncated {
		issues = append(issues, Issue{Path: metaPath, Error: fmt.Sprintf("conda-meta exceeds %d entries; record scan truncated", maxRecordsPerPrefix)})
	}
	if !hasRecord {
		return Environment{}, false, issues
	}
	exe := getVenvExe(prefix, "")
	env := Environment{Name: filepath.Base(prefix), Path: prefix, Kind: KindConda, Prefix: prefix, Executable: exe, Modified: meta.ModTime()}
	created, err := getFileCreatedTS(scope, "conda-meta", meta)
	if err != nil {
		issues = append(issues, issueFromError(metaPath, err))
	} else {
		env.Created = created
	}
	if !readHistory {
		return env, true, issues
	}
	rev, err := readRevision(ctx, metaRoot, "history")
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		issues = append(issues, issueFromError(filepath.Join(metaPath, "history"), err))
	}
	env.Revision = rev
	return env, true, issues
}

// hasRecordEntry reports whether conda-meta holds a regular .json file. The first match
// ends the search. truncated is set when the listing exceeded the entry bound.
func hasRecordEntry(ctx context.Context, metaRoot *os.Root) (found, truncated bool, err error) {
	dir, err := metaRoot.Open(".")
	if err != nil {
		return false, false, err
	}
	defer func() { _ = dir.Close() }()
	entries, err := dir.ReadDir(maxRecordsPerPrefix + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return false, false, err
	}
	if len(entries) > maxRecordsPerPrefix {
		entries = entries[:maxRecordsPerPrefix]
		truncated = true
	}
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return false, truncated, err
		}
		if recordIsCandidate(entry.Name()) && entry.Type().IsRegular() {
			return true, truncated, nil
		}
	}
	return false, truncated, nil
}

// readRevision reads conda-meta/history. The entry is Lstat'ed inside the scope first: a
// symlink or any non-regular entry, and any file over the byte bound, is an error and
// yields no revision. Only then is it opened and read through the bounded reader.
func readRevision(ctx context.Context, metaRoot *os.Root, name string) (*int, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := metaRoot.Lstat(name)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("history is not a regular file")
	}
	if info.Size() > maxHistoryBytes {
		return nil, fmt.Errorf("history exceeds %d bytes", maxHistoryBytes)
	}
	file, err := metaRoot.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	return boundedHistoryRevision(ctx, file)
}

// normalizeEnvs populates missing info.
// It also adds any missing global environments.
func normalizeEnvs(environments []Environment) (normAll []Environment, issuesAll []Issue) {
	// Normalize the known global envs first.
	globalVersions := make(map[string]string)
	global := make(map[string]int)
	virtual := make(map[string]int)
	for _, env := range environments {
		if env.IsGlobal() {
			var issues []Issue
			env, issues = normalizeGlobalEnv(env)
			if _, ok := globalVersions[env.Path]; ok {
				// Ignore the duplicate.
				continue
			}
			issuesAll = append(issuesAll, issues...)
			globalVersions[env.Path] = env.Version
			global[env.Path] = len(normAll)
		} else {
			if _, ok := virtual[env.Path]; ok {
				// Ignore the duplicate.
				continue
			}
			virtual[env.Path] = len(normAll)
		}
		normAll = append(normAll, env)
	}

	// Normalize the virtual envs.
	for _, i := range virtual {
		env := normAll[i]
		baseExe, version, issues := resolveBaseEnv(env, globalVersions)
		issuesAll = append(issuesAll, issues...)
		if env.Base == "" {
			env.Base = baseExe
		}
		if env.Version == "" {
			env.Version = version
		}
		env, issues = normalizeVirtualEnv(env)
		issuesAll = append(issuesAll, issues...)
		normAll[i] = env

		// Add the base, if not known already.
		if baseExe != "" {
			if version, ok := globalVersions[baseExe]; !ok {
				// It must not be in the global map either.
				base, err := findGlobal(baseExe, env.Version)
				if err != nil {
					issues = append(issues, issueFromError(baseExe, err))
					globalVersions[baseExe] = ""
				} else {
					globalVersions[baseExe] = base.Version
					global[baseExe] = len(normAll)
					normAll = append(normAll, base)
				}
			} else if version == "" {
				if i, ok := global[baseExe]; ok {
					base := &normAll[i]
					if base.Version == "" {
						base.Version = env.Version
					}
				} else {
					// It must be an earlier failure.
				}
			}
		}
	}

	return
}

func normalizeGlobalEnv(env Environment) (norm Environment, issues []Issue) {
	// XXX Verify env.Path is set.

	if env.Executable == "" {
		env.Executable = env.Path
	} else {
		// XXX Make sure it matches?
	}

	if env.Prefix == "" {
		env.Prefix = getGlobalPrefix(env.Executable)
	}

	// XXX Fill in missing timestamps?

	if env.Version == "" {
		version, err := getVersionFromCLI(env.Executable)
		if err != nil {
			issues = append(issues, issueFromError(env.Executable, err))
		} else {
			env.Version = version
		}
	}

	if env.Executable == getGlobalExe(env.Prefix, "") {
		env.Executable = getGlobalExe(env.Prefix, env.Version)
		env.Path = env.Executable
	}

	if env.Base == "" {
		env.Base = env.Executable
	}

	return env, issues
}

func normalizeVirtualEnv(env Environment) (norm Environment, issues []Issue) {
	// XXX Verify env.Path is set.

	if env.Prefix == "" {
		env.Prefix = env.Path
	} else {
		// XXX Make sure it matches?
	}

	// XXX Fill in missing timestamps?

	if env.Version == "" {
		exe := env.Executable
		if exe == "" {
			exe = getVenvExe(env.Prefix, "")
		}
		version, err := getVersionFromCLI(exe)
		if err != nil {
			issues = append(issues, issueFromError(exe, err))
		} else {
			env.Version = version
		}
	}

	if env.Executable == getVenvExe(env.Prefix, "") {
		env.Executable = getVenvExe(env.Prefix, env.Version)
	}

	if env.Base == "" {
		baseExe, _, resIssues := resolveBaseEnv(env, nil)
		issues = append(issues, resIssues...)
		env.Base = baseExe
	}

	return env, issues
}

func resolveBaseEnv(env Environment, globalVersions map[string]string) (baseExe string, version string, issues []Issue) {
	baseExe = env.Base
	version = env.Version

	if baseExe != "" {
		if version == "" {
			version = globalVersions[baseExe]
		}
		if version != "" {
			return baseExe, version, issues
		}
		if env.Kind == KindVenv {
			filename := filepath.Join(env.Prefix, pyvenvMarker)
			cfgBase, cfgVersion, err := readVenvCfg(filename)
			if err != nil {
				issues = append(issues, issueFromError(filename, err))
			} else {
				if cfgBase != baseExe {
					// XXX Fail?
				}
				if cfgVersion != "" {
					return baseExe, cfgVersion, nil
				}
			}
		}
	} else {
		if env.IsGlobal() {
			baseExe = env.Executable
		} else if env.Kind == KindConda {
			// ???
		} else {
			if env.Kind == KindVenv {
				filename := filepath.Join(env.Prefix, pyvenvMarker)
				cfgBase, cfgVersion, err := readVenvCfg(filename)
				if err != nil {
					issues = append(issues, issueFromError(filename, err))
				} else {
					baseExe = cfgBase
					if version == "" {
						version = cfgVersion
					}
					// XXX Otherwise make sure it matches?
				}
			}
			if baseExe == "" {
				exe := getVenvExe(env.Prefix, version)
				identified, baseVersion, err := identifyBase(exe)
				if err != nil {
					issues = append(issues, issueFromError(exe, err))
				} else {
					baseExe = identified
					if version == "" {
						version = baseVersion
					}
				}
			}
		}
	}

	if version == "" {
		cliVersion, err := getVersionFromCLI(env.Executable)
		if err != nil {
			issues = append(issues, issueFromError(env.Executable, err))
		} else {
			version = cliVersion
		}
	}

	return baseExe, version, issues
}

func readVenvCfg(filename string) (string, string, error) {
	cfg, err := readIni(filename)
	if err != nil {
		return "", "", err
	}
	version := cfg["version"]
	base := cfg["executable"]
	if base == "" {
		basePrefix := filepath.Dir(cfg["home"])
		if basePrefix != "" {
			base = getGlobalExe(basePrefix, version)
		}
	}
	// XXX Normalize it?
	return base, version, nil
}

func identifyBase(exe string) (string, string, error) {
	// Ask the Python executable.
	cmd := exec.Command(exe, "-c", "import sys; print(sys.base_prefix, sys.version, sep='|;')")
	line, err := cmd.Output()
	if err != nil {
		return "", "", nil
	}
	// We don't check if it exists.  The caller can do that.
	parts := strings.Split(string(line), "|;")
	if len(parts) != 2 {
		// XXX Fail?
	}
	basePrefix, version := parts[0], parts[1]
	version = strings.Fields(version)[0]
	return getGlobalExe(basePrefix, version), version, nil
}

//func isExecutableFile(filename string) bool {
//	info, err := os.Lstat(filename)
//	if err != nil {
//		return false
//	}
//	if !info.Mode().IsRegular() {
//		// Symlinks and directories aren't okay.
//		return false
//	}
//	// XXX Check for executable permissions.
//	return true
//}

func findGlobal(exe string, version string) (Environment, error) {
	kind := KindUser
	if isSystemInstallation(exe) {
		kind = KindSystem
	}

	prefix := getGlobalPrefix(exe)
	bindir := filepath.Dir(exe)
	exeName := filepath.Base(exe)

	scope, err := os.OpenRoot(bindir)
	if err != nil {
		return Environment{}, err
	}
	defer func() { _ = scope.Close() }()

	info, err := scope.Lstat(exeName)
	if err != nil {
		return Environment{}, err
	}
	created, err := getFileCreatedTS(scope, exeName, info)
	if err != nil {
		return Environment{}, err
	}
	modified := info.ModTime()

	if version == "" {
		version, _ = getVersionFromCLI(exe)
	}

	env := Environment{Path: exe, Kind: kind, Version: version, Prefix: prefix, Executable: exe, Base: exe, Created: created, Modified: modified}

	return env, nil
}

func isSystemInstallation(exe string) bool {
	// XXX Figure it out.
	return false
}

func getGlobalPrefix(exe string) string {
	bindir := filepath.Dir(exe)
	if runtime.GOOS == "windows" {
		return bindir
	} else {
		if filepath.Base(bindir) != "bin" {
			return ""
		}
		return filepath.Dir(bindir)
	}
}

func getGlobalExe(prefix string, version string) string {
	subver := "3"
	if version != "" {
		match := regexp.MustCompile(`^(?:python)?(\d+)\.(\d+)`).FindStringSubmatch(version)
		major, minor := match[1], match[2]
		subver = fmt.Sprintf("%s.%s", major, minor)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(prefix, fmt.Sprintf("python%s.exe", subver))
	} else {
		return filepath.Join(prefix, "bin", fmt.Sprintf("python%s", subver))
	}
}

func getVenvExe(prefix string, version string) string {
	subver := "3"
	if version != "" {
		match := regexp.MustCompile(`^(?:python)?(\d+)\.(\d+)`).FindStringSubmatch(version)
		major, minor := match[1], match[2]
		subver = fmt.Sprintf("%s.%s", major, minor)
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(prefix, "Scripts", fmt.Sprintf("python%s.exe", subver))
	} else {
		return filepath.Join(prefix, "bin", fmt.Sprintf("python%s", subver))
	}
}

func getVersionFromCLI(exe string) (string, error) {
	// Run "Python -V".
	cmd := exec.Command(exe, "-V")
	out, err := cmd.Output()
	if err != nil {
		return "", nil
	}
	for _, value := range strings.Fields(string(out)) {
		if value[0] >= '0' && value[0] <= '9' {
			return value, nil
		}
	}
	return "", nil
}

func readIni(filename string) (map[string]string, error) {
	infile, err := os.Open(filename)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	} else if err != nil {
		return nil, err
	}
	defer func() { _ = infile.Close() }()

	cfg := make(map[string]string)
	reader := bufio.NewReader(infile)
	for {
		line, err := reader.ReadString('\n')
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "#") {
			parts := strings.SplitN(line, "=", 2)
			if len(parts) == 2 {
				key, value := strings.TrimSpace(parts[0]), strings.TrimSpace(parts[1])
				if key != "" {
					cfg[key] = value
				}
			}
		}
		if err != nil {
			break
		}
	}
	return cfg, nil
}
