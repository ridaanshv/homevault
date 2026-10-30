package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"homevault/internal/auth"
	"homevault/internal/config"
	"homevault/internal/server"
	"homevault/internal/storage"
)

// DesktopState represents the complete configuration and live server status for the Desktop Management Window.
type DesktopState struct {
	StorageDir      string        `json:"storageDir"`
	OwnerConfigured bool          `json:"ownerConfigured"`
	Port            int           `json:"port"`
	AllowLAN        bool          `json:"allowLan"`
	DiscoveredIPs   []string      `json:"discoveredIps"`
	ServerStatus    server.Status `json:"serverStatus"`
	ConfigPath      string        `json:"configPath"`
	BackupWarning   string        `json:"backupWarning"`
}

// App is the Wails desktop controller bound to the native Windows management window.
type App struct {
	ctx        context.Context
	cfgMgr     *config.Manager
	sessions   *auth.SessionManager
	fileServer *server.FileServer
}

// NewApp creates the Wails desktop controller.
func NewApp(cfgMgr *config.Manager, sessions *auth.SessionManager, uiFS fs.FS) *App {
	fsrv := server.NewFileServer(cfgMgr, sessions, uiFS)
	return &App{
		cfgMgr:     cfgMgr,
		sessions:   sessions,
		fileServer: fsrv,
	}
}

func (a *App) startup(ctx context.Context) {
	a.ctx = ctx
	// If both dedicated storage and owner password were already configured, initialize vault (server starts on user command or auto-starts on localhost)
	cfg := a.cfgMgr.Get()
	if cfg.StorageDir != "" {
		if v, err := storage.NewVault(cfg.StorageDir, filepath.Dir(a.cfgMgr.ConfigPath())); err == nil {
			a.fileServer.SetVault(v)
		}
	}
}

func (a *App) shutdown(ctx context.Context) {
	stopCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_ = a.fileServer.Stop(stopCtx)
}

// GetDesktopState returns current configuration, network addresses, and server status to the desktop window.
func (a *App) GetDesktopState() (*DesktopState, error) {
	cfg := a.cfgMgr.Get()
	return &DesktopState{
		StorageDir:      cfg.StorageDir,
		OwnerConfigured: cfg.PasswordHash != "" && cfg.PasswordSalt != "",
		Port:            cfg.Port,
		AllowLAN:        cfg.AllowLAN,
		DiscoveredIPs:   server.DiscoverPrivateLANIPs(),
		ServerStatus:    a.fileServer.GetStatus(),
		ConfigPath:      a.cfgMgr.ConfigPath(),
		BackupWarning:   "Important: HomeVault stores files in a single folder on this computer. It is not a redundant backup service. Always keep separate backups of critical files.",
	}, nil
}

// PickStorageDirectory opens the native Windows folder selection dialog and returns the selected path without saving it yet.
func (a *App) PickStorageDirectory() (string, error) {
	if a.ctx == nil {
		return "", errors.New("desktop window context is not ready")
	}
	selected, err := runtime.OpenDirectoryDialog(a.ctx, runtime.OpenDialogOptions{
		Title:                "Select Dedicated HomeVault Storage Folder (Never select an entire drive or personal folder)",
		CanCreateDirectories: true,
	})
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(selected), nil
}

// SetStorageDirectory validates that dirPath is a safe dedicated storage folder and saves the choice to config.json.
func (a *App) SetStorageDirectory(dirPath string) (*DesktopState, error) {
	exeDir := ""
	if exePath, err := os.Executable(); err == nil {
		exeDir = filepath.Dir(exePath)
	}
	cwd, _ := os.Getwd()

	canonicalDir, err := storage.ValidateDedicatedDirectory(
		dirPath,
		filepath.Dir(a.cfgMgr.ConfigPath()),
		exeDir,
		cwd,
	)
	if err != nil {
		return nil, err
	}

	vault, err := storage.NewVault(canonicalDir, filepath.Dir(a.cfgMgr.ConfigPath()), exeDir, cwd)
	if err != nil {
		return nil, err
	}

	if err := a.cfgMgr.Update(func(c *config.Config) error {
		c.StorageDir = canonicalDir
		return nil
	}); err != nil {
		return nil, fmt.Errorf("save storage configuration: %w", err)
	}

	a.fileServer.SetVault(vault)
	return a.GetDesktopState()
}

// SetupOwnerPassword sets or updates the single-owner password using Argon2id hashing.
func (a *App) SetupOwnerPassword(currentPassword, newPassword string) (*DesktopState, error) {
	cfg := a.cfgMgr.Get()
	if cfg.PasswordHash != "" && cfg.PasswordSalt != "" {
		if err := auth.VerifyPassword(currentPassword, cfg.PasswordHash, cfg.PasswordSalt); err != nil {
			return nil, errors.New("current owner password is incorrect")
		}
	}

	hashB64, saltB64, err := auth.HashPassword(newPassword)
	if err != nil {
		return nil, err
	}

	if err := a.cfgMgr.Update(func(c *config.Config) error {
		c.PasswordHash = hashB64
		c.PasswordSalt = saltB64
		return nil
	}); err != nil {
		return nil, fmt.Errorf("save owner password: %w", err)
	}

	a.sessions.RevokeAll()
	return a.GetDesktopState()
}

// StartServer starts the bundled HTTP file service.
func (a *App) StartServer() (*DesktopState, error) {
	if _, err := a.fileServer.Start(); err != nil {
		return nil, err
	}
	return a.GetDesktopState()
}

// StopServer stops the bundled HTTP file service and revokes active browser sessions.
func (a *App) StopServer() (*DesktopState, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := a.fileServer.Stop(ctx); err != nil {
		return nil, err
	}
	return a.GetDesktopState()
}

// SetNetworkMode updates the network binding mode (localhost-only default vs. explicit Home LAN opt-in) and port.
func (a *App) SetNetworkMode(allowLAN bool, port int) (*DesktopState, error) {
	if port < 1024 || port > 65535 {
		return nil, errors.New("port must be between 1024 and 65535")
	}

	wasRunning := a.fileServer.GetStatus().Running
	if wasRunning {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = a.fileServer.Stop(ctx)
		cancel()
	}

	if err := a.cfgMgr.Update(func(c *config.Config) error {
		c.AllowLAN = allowLAN
		c.Port = port
		return nil
	}); err != nil {
		return nil, err
	}

	if wasRunning {
		if _, err := a.fileServer.Start(); err != nil {
			return nil, err
		}
	}
	return a.GetDesktopState()
}

// OpenInBrowser opens the specified local vault URL in the user's default web browser.
func (a *App) OpenInBrowser(targetURL string) error {
	if a.ctx == nil {
		return errors.New("desktop context unavailable")
	}
	if !strings.HasPrefix(targetURL, "http://127.0.0.1:") && !strings.HasPrefix(targetURL, "http://192.168.") && !strings.HasPrefix(targetURL, "http://10.") && !strings.HasPrefix(targetURL, "http://172.") {
		return errors.New("only local vault URLs may be opened")
	}
	runtime.BrowserOpenURL(a.ctx, targetURL)
	return nil
}
