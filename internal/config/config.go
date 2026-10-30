package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	DefaultPort           = 8420
	DefaultMaxUploadBytes = 2 * 1024 * 1024 * 1024 // 2 GiB default max upload
)

// Config holds the persisted settings for HomeVault.
// It is stored in %LOCALAPPDATA%\HomeVault\config.json outside the shared storage directory.
type Config struct {
	StorageDir     string `json:"storageDir"`
	PasswordHash   string `json:"passwordHash"`
	PasswordSalt   string `json:"passwordSalt"`
	Port           int    `json:"port"`
	AllowLAN       bool   `json:"allowLan"`
	LANBindIP      string `json:"lanBindIp"`
	MaxUploadBytes int64  `json:"maxUploadBytes"`
	UpdatedAt      string `json:"updatedAt"`
}

// Manager provides thread-safe, atomic persistence for Config.
type Manager struct {
	mu         sync.RWMutex
	configPath string
	cfg        Config
}

// DefaultConfigPath returns %LOCALAPPDATA%\HomeVault\config.json on Windows.
func DefaultConfigPath() (string, error) {
	localAppData := os.Getenv("LOCALAPPDATA")
	if localAppData == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", fmt.Errorf("cannot determine user home directory: %w", err)
		}
		localAppData = filepath.Join(home, "AppData", "Local")
	}
	return filepath.Join(localAppData, "HomeVault", "config.json"), nil
}

// NewManager loads or initializes configuration at the given path.
// If configPath is empty, DefaultConfigPath() is used.
func NewManager(configPath string) (*Manager, error) {
	if configPath == "" {
		var err error
		configPath, err = DefaultConfigPath()
		if err != nil {
			return nil, err
		}
	}
	absPath, err := filepath.Abs(configPath)
	if err != nil {
		return nil, fmt.Errorf("resolve config path: %w", err)
	}

	m := &Manager{
		configPath: absPath,
		cfg: Config{
			Port:           DefaultPort,
			AllowLAN:       false, // Localhost only by default
			MaxUploadBytes: DefaultMaxUploadBytes,
		},
	}

	if err := m.Load(); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return m, nil
}

// ConfigPath returns the absolute path of the config.json file.
func (m *Manager) ConfigPath() string {
	return m.configPath
}

// Get returns a copy of the current configuration.
func (m *Manager) Get() Config {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg
}

// IsReady returns true when both a dedicated storage directory and an owner password are set.
func (m *Manager) IsReady() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.cfg.StorageDir != "" && m.cfg.PasswordHash != "" && m.cfg.PasswordSalt != ""
}

// Load reads config.json from disk if it exists.
func (m *Manager) Load() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	data, err := os.ReadFile(m.configPath)
	if err != nil {
		return err
	}

	var loaded Config
	if err := json.Unmarshal(data, &loaded); err != nil {
		return fmt.Errorf("parse config.json: %w", err)
	}

	if loaded.Port <= 0 || loaded.Port > 65535 {
		loaded.Port = DefaultPort
	}
	if loaded.MaxUploadBytes <= 0 {
		loaded.MaxUploadBytes = DefaultMaxUploadBytes
	}

	m.cfg = loaded
	return nil
}

// Update modifies the configuration under a write lock and atomically saves it to disk.
func (m *Manager) Update(fn func(c *Config) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	next := m.cfg
	if err := fn(&next); err != nil {
		return err
	}
	if next.Port <= 0 || next.Port > 65535 {
		next.Port = DefaultPort
	}
	if next.MaxUploadBytes <= 0 {
		next.MaxUploadBytes = DefaultMaxUploadBytes
	}
	next.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	if err := writeAtomicJSON(m.configPath, next); err != nil {
		return err
	}
	m.cfg = next
	return nil
}

func writeAtomicJSON(targetPath string, v any) error {
	dir := filepath.Dir(targetPath)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}

	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}

	tmpPath := targetPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0600)
	if err != nil {
		return fmt.Errorf("create temp config file: %w", err)
	}

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("write temp config file: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("sync temp config file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("close temp config file: %w", err)
	}

	if err := os.Rename(tmpPath, targetPath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("replace config file: %w", err)
	}
	return nil
}
