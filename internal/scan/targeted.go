package scan

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/cgilbert61/G1-Muster/internal/model"
)

// knownUserSubdirs are standard per-user directories where SSH keys, GPG keys,
// cloud credentials, Kubernetes configs, and local dev CAs are stored.
var knownUserSubdirs = []string{
	".ssh",
	".gnupg",
	".kube",
	".docker",
	".aws",
	".azure",
	".pki",
	filepath.Join(".config", "sops"),
	filepath.Join(".config", "gcloud"),
	filepath.Join("AppData", "Roaming", "gnupg"),
	filepath.Join("AppData", "Local", "mkcert"),
}

// knownWindowsSystemSubdirs are standard system-level Windows paths (relative to a drive root like C:\)
// where OpenSSH, TLS servers, OpenSSL, and custom certificate stores reside.
var knownWindowsSystemSubdirs = []string{
	filepath.Join("ProgramData", "ssh"),
	filepath.Join("ProgramData", "Microsoft", "Crypto", "RSA", "MachineKeys"),
	"nginx",
	filepath.Join("nginx", "conf"),
	filepath.Join("Apache24", "conf"),
	"inetpub",
	filepath.Join("Program Files", "OpenSSL-Win64", "bin"),
	filepath.Join("Program Files", "OpenSSL", "bin"),
	filepath.Join("Program Files", "Git", "usr", "ssl"),
	"certs",
	"ssl",
	"pki",
}

// knownUnixSystemSubdirs are standard Linux/macOS system paths (relative to / or a mounted host root)
// where TLS certificates, CAs, SSH configs/keys, and reverse-proxy configs live.
var knownUnixSystemSubdirs = []string{
	filepath.Join("etc", "ssl"),
	filepath.Join("etc", "pki"),
	filepath.Join("etc", "certs"),
	filepath.Join("etc", "ca-certificates"),
	filepath.Join("etc", "letsencrypt"),
	filepath.Join("etc", "ssh"),
	filepath.Join("etc", "nginx"),
	filepath.Join("etc", "apache2"),
	filepath.Join("etc", "httpd"),
	filepath.Join("etc", "haproxy"),
	filepath.Join("etc", "postgresql"),
	filepath.Join("var", "lib", "postgresql"),
	filepath.Join("etc", "mysql"),
	filepath.Join("etc", "redis"),
	filepath.Join("etc", "vault.d"),
	filepath.Join("etc", "kubernetes", "pki"),
	filepath.Join("usr", "local", "share", "ca-certificates"),
	filepath.Join("var", "lib", "acme"),
}

// knownFolderSubdirs are checked when the operator points targeted mode at a specific
// project or mounted directory (e.g. /demo-estate or D:\my-project).
var knownFolderSubdirs = []string{
	filepath.Join("etc", "ssl"),
	filepath.Join("etc", "pki"),
	filepath.Join("etc", "ssh"),
	filepath.Join("etc", "nginx"),
	filepath.Join("etc", "apache2"),
	filepath.Join("etc", "httpd"),
	filepath.Join("etc", "haproxy"),
	filepath.Join("etc", "letsencrypt"),
	filepath.Join("ProgramData", "ssh"),
	".ssh",
	".gnupg",
	".kube",
	".docker",
	".aws",
	".azure",
	".pki",
	"certs",
	"keys",
	"ssl",
	"pki",
	"tls",
	"local-ca",
}

// KnownCryptoDirs resolves the existing known cryptographic directories for a targeted scan.
// It avoids walking an entire drive by jumping directly to standard OS, server, and user
// key/certificate locations, plus any explicit extraDirs provided by the operator.
func KnownCryptoDirs(localRoot string, extraDirs []string) []string {
	var candidates []string
	seen := make(map[string]bool)

	addIfExists := func(p string) {
		if strings.TrimSpace(p) == "" {
			return
		}
		clean := filepath.Clean(p)
		key := clean
		if runtime.GOOS == "windows" {
			key = strings.ToLower(clean)
		}
		if seen[key] {
			return
		}
		if info, err := os.Stat(clean); err == nil && info.IsDir() {
			seen[key] = true
			candidates = append(candidates, clean)
		}
	}

	home, _ := os.UserHomeDir()
	trimmedRoot := strings.TrimSpace(localRoot)
	cleanRoot := ""
	if trimmedRoot != "" {
		cleanRoot = filepath.Clean(trimmedRoot)
	}

	isDriveRoot := isWindowsDriveRoot(cleanRoot)
	isUnixRoot := cleanRoot == "/" || cleanRoot == "/host" || cleanRoot == "/pc-home"
	isHomeRoot := home != "" && cleanRoot != "" && samePath(cleanRoot, home)

	switch {
	case cleanRoot == "":
		// No explicit LocalRoot: target the live host's known user + OS crypto locations.
		if home != "" {
			for _, sub := range knownUserSubdirs {
				addIfExists(filepath.Join(home, sub))
			}
		}
		if runtime.GOOS == "windows" {
			sysDrive := os.Getenv("SystemDrive")
			if sysDrive == "" {
				sysDrive = "C:"
			}
			driveRoot := sysDrive + `\`
			for _, sub := range knownWindowsSystemSubdirs {
				addIfExists(filepath.Join(driveRoot, sub))
			}
		} else {
			for _, sub := range knownUnixSystemSubdirs {
				addIfExists(filepath.Join("/", sub))
			}
		}

	case isDriveRoot:
		// Windows drive root (e.g. C:\ or D:\): target known Windows system locations on that drive
		// plus the current user's profile crypto dirs if home lives on this drive.
		for _, sub := range knownWindowsSystemSubdirs {
			addIfExists(filepath.Join(cleanRoot, sub))
		}
		if home != "" && strings.EqualFold(filepath.VolumeName(home), filepath.VolumeName(cleanRoot)) {
			for _, sub := range knownUserSubdirs {
				addIfExists(filepath.Join(home, sub))
			}
		}

	case isHomeRoot:
		for _, sub := range knownUserSubdirs {
			addIfExists(filepath.Join(cleanRoot, sub))
		}

	case isUnixRoot:
		for _, sub := range knownUnixSystemSubdirs {
			addIfExists(filepath.Join(cleanRoot, sub))
		}
		for _, sub := range knownUserSubdirs {
			addIfExists(filepath.Join(cleanRoot, sub))
		}
		if cleanRoot == "/" && home != "" && home != "/" {
			for _, sub := range knownUserSubdirs {
				addIfExists(filepath.Join(home, sub))
			}
		}

	default:
		// Specific directory (e.g. /demo-estate, D:\my-certs, or a project directory):
		// check known crypto subdirs inside it first; if none exist, include the folder itself.
		before := len(candidates)
		for _, sub := range knownFolderSubdirs {
			addIfExists(filepath.Join(cleanRoot, sub))
		}
		if len(candidates) == before {
			addIfExists(cleanRoot)
		}
	}

	for _, extra := range extraDirs {
		addIfExists(extra)
	}

	return candidates
}

func isWindowsDriveRoot(p string) bool {
	if len(p) == 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		c := p[0]
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	}
	if len(p) == 2 && p[1] == ':' {
		c := p[0]
		return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
	}
	return false
}

func samePath(a, b string) bool {
	ca, cb := filepath.Clean(a), filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ca, cb)
	}
	return ca == cb
}

// discoverTargetedDirs scans only the resolved targeted directories (and any direct top-level
// crypto files in localRoot when localRoot is a specific non-root directory), without walking
// unrelated parts of the drive.
func discoverTargetedDirs(localRoot string, extraDirs, skipList []string) (configs, certs, keys, scannedDirs []string) {
	dirs := KnownCryptoDirs(localRoot, extraDirs)
	skipDirs := buildSkipDirSet(skipList)

	seenFiles := make(map[string]bool)
	addUnique := func(dst *[]string, p string) {
		k := p
		if runtime.GOOS == "windows" {
			k = strings.ToLower(p)
		}
		if !seenFiles[k] {
			seenFiles[k] = true
			*dst = append(*dst, p)
		}
	}

	for _, dir := range dirs {
		scannedDirs = append(scannedDirs, dir)
		_ = filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if path != dir && skipDirs[strings.ToLower(d.Name())] {
					return filepath.SkipDir
				}
				return nil
			}
			classifyCryptoFile(path, d, func(kind, p string) {
				switch kind {
				case "config":
					addUnique(&configs, p)
				case "cert":
					addUnique(&certs, p)
				case "key":
					addUnique(&keys, p)
				}
			})
			return nil
		})
	}

	// If localRoot is a specific folder (not a drive/system root) and wasn't already walked
	// in full, also inspect direct top-level files inside localRoot (non-recursively).
	if trimmed := strings.TrimSpace(localRoot); trimmed != "" {
		cleanRoot := filepath.Clean(trimmed)
		if !isWindowsDriveRoot(cleanRoot) && cleanRoot != "/" {
			if entries, err := os.ReadDir(cleanRoot); err == nil {
				for _, e := range entries {
					if e.IsDir() {
						continue
					}
					full := filepath.Join(cleanRoot, e.Name())
					classifyCryptoFile(full, e, func(kind, p string) {
						switch kind {
						case "config":
							addUnique(&configs, p)
						case "cert":
							addUnique(&certs, p)
						case "key":
							addUnique(&keys, p)
						}
					})
				}
			}
		}
	}

	return configs, certs, keys, scannedDirs
}

func buildSkipDirSet(skipList []string) map[string]bool {
	skipDirs := map[string]bool{
		".git": true, ".muster-cap": true,
		"$recycle.bin": true, "system volume information": true,
		"temp": true, "tmp": true,
	}
	for _, s := range skipList {
		if v := strings.ToLower(strings.TrimSpace(s)); v != "" {
			skipDirs[v] = true
		}
	}
	return skipDirs
}

func classifyCryptoFile(path string, d os.DirEntry, emit func(kind, path string)) {
	info, iErr := d.Info()
	if iErr != nil || info.Size() == 0 || info.Size() > 5*1024*1024 {
		return
	}
	base := strings.ToLower(d.Name())
	ext := strings.ToLower(filepath.Ext(base))
	switch {
	case base == "sshd_config" || base == "ssh_config" ||
		isDataPlaneConfig(path) ||
		isRepoTLSConfigCandidate(path) ||
		strings.Contains(base, "nginx") && ext == ".conf" ||
		(strings.Contains(base, "apache") || strings.Contains(base, "httpd")) && ext == ".conf" ||
		strings.Contains(base, "haproxy") && ext == ".cfg":
		emit("config", path)
	case ext == ".pem" || ext == ".crt" || ext == ".cer" || ext == ".der":
		if raw, rErr := model.ReadFileConfined(path); rErr == nil {
			if _, cErr := parseCertFile(raw); cErr == nil || DetectPQCFromBytes(raw).Matched {
				emit("cert", path)
			} else if strings.Contains(string(raw), "PRIVATE KEY") {
				emit("key", path)
			}
		}
	case ext == ".p12" || ext == ".pfx" || isKubeconfigPath(path) || isJKSPath(path):
		emit("cert", path)
	case ext == ".key" || base == "id_ed25519" || base == "id_rsa" || base == "id_ecdsa":
		if !strings.HasSuffix(base, ".mldsa65") && !strings.HasSuffix(base, ".pub") {
			emit("key", path)
		}
	}
}
