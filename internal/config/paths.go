package config

import (
	"errors"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
)

// DefaultPath is where check looks for a config file when -config is not
// given: $XDG_CONFIG_HOME/stallhound/config.yaml, else
// ~/.config/stallhound/config.yaml, on Linux and macOS alike.
func DefaultPath() string {
	if x := os.Getenv("XDG_CONFIG_HOME"); x != "" && os.Getenv("SUDO_USER") == "" {
		return filepath.Join(x, "stallhound", "config.yaml")
	}
	return filepath.Join(homeDir(), ".config", "stallhound", "config.yaml")
}

// homeDir is the invoking user's home, also under sudo, so that
// `sudo stallhound` reads the same file as `stallhound`.
func homeDir() string {
	if u := os.Getenv("SUDO_USER"); u != "" && os.Geteuid() == 0 {
		if usr, err := user.Lookup(u); err == nil && usr.HomeDir != "" {
			return usr.HomeDir
		}
		if runtime.GOOS == "darwin" {
			// Without cgo, os/user reads /etc/passwd, which on macOS lists
			// only system accounts.
			return filepath.Join("/Users", u)
		}
	}
	h, _ := os.UserHomeDir()
	return h
}

// Load reads the config file at path, or at DefaultPath when path is "".
// A missing default file is not an error: the built-in targets are used.
// It returns the file it read, or "" when it read none.
func Load(path string) (*Config, string, error) {
	explicit := path != ""
	if !explicit {
		path = DefaultPath()
	}
	b, err := os.ReadFile(path)
	switch {
	case err == nil:
	case errors.Is(err, fs.ErrNotExist) && !explicit:
		b, path = nil, ""
	default:
		return nil, "", err
	}
	c, err := Parse(b)
	if err != nil {
		return nil, "", err
	}
	return c, path, nil
}
