package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"homevault/internal/auth"
	"homevault/internal/config"
	"homevault/internal/storage"
)

// Status describes the live state of the bundled HTTP file server.
type Status struct {
	Running        bool     `json:"running"`
	BindAddress    string   `json:"bindAddress"`
	Port           int      `json:"port"`
	AllowLAN       bool     `json:"allowLan"`
	LocalURL       string   `json:"localUrl"`
	LANURLs        []string `json:"lanUrls"`
	StorageDir     string   `json:"storageDir"`
	OwnerReady     bool     `json:"ownerReady"`
	MaxUploadBytes int64    `json:"maxUploadBytes"`
}

// FileServer manages the embedded HTTP server and API routes for HomeVault.
type FileServer struct {
	mu         sync.RWMutex
	cfgMgr     *config.Manager
	sessions   *auth.SessionManager
	vault      *storage.Vault
	uiFS       fs.FS
	httpServer *http.Server
	listener   net.Listener
	running    bool
	bindAddr   string
	actualPort int
}

// NewFileServer creates a new bundled HTTP file server instance.
func NewFileServer(cfgMgr *config.Manager, sessions *auth.SessionManager, uiFS fs.FS) *FileServer {
	return &FileServer{
		cfgMgr:   cfgMgr,
		sessions: sessions,
		uiFS:     uiFS,
	}
}

// SetVault updates the active storage vault instance.
func (s *FileServer) SetVault(v *storage.Vault) {
	s.mu.Lock()
	s.vault = v
	s.mu.Unlock()
}

// GetVault returns the active storage vault instance.
func (s *FileServer) GetVault() *storage.Vault {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.vault
}

// Start launches the HTTP listener. It requires both a dedicated storage directory and an owner password.
func (s *FileServer) Start() (*Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.running {
		return s.statusLocked(), nil
	}

	cfg := s.cfgMgr.Get()
	if cfg.StorageDir == "" || cfg.PasswordHash == "" || cfg.PasswordSalt == "" {
		return nil, errors.New("cannot start server until a dedicated storage directory and owner password are configured")
	}

	if s.vault == nil || !strings.EqualFold(s.vault.RootDir(), cfg.StorageDir) {
		v, err := storage.NewVault(cfg.StorageDir, filepath.Dir(s.cfgMgr.ConfigPath()))
		if err != nil {
			return nil, fmt.Errorf("open storage vault: %w", err)
		}
		s.vault = v
	}

	bindHost := "127.0.0.1"
	if cfg.AllowLAN {
		if cfg.LANBindIP != "" && isPrivateLANIP( net.ParseIP(cfg.LANBindIP) ) {
			// Listen on all local interfaces so both 127.0.0.1 and the LAN IP work on the host and LAN
			bindHost = "0.0.0.0"
		} else {
			bindHost = "0.0.0.0"
		}
	}

	listenAddr := fmt.Sprintf("%s:%d", bindHost, cfg.Port)
	ln, err := net.Listen("tcp4", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("listen on %s: %w", listenAddr, err)
	}

	tcpAddr, ok := ln.Addr().(*net.TCPAddr)
	actualPort := cfg.Port
	if ok {
		actualPort = tcpAddr.Port
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/session", s.handleSessionInfo)
	mux.HandleFunc("/api/v1/login", s.handleLogin)
	mux.HandleFunc("/api/v1/logout", s.handleLogout)
	mux.HandleFunc("/api/v1/files", s.handleListFiles)
	mux.HandleFunc("/api/v1/folders", s.handleCreateFolder)
	mux.HandleFunc("/api/v1/upload", s.handleUpload)
	mux.HandleFunc("/api/v1/download", s.handleDownload)
	mux.HandleFunc("/", s.handleFrontend)

	srv := &http.Server{
		Handler:           s.securityHeadersMiddleware(s.networkGuardMiddleware(mux)),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	s.httpServer = srv
	s.listener = ln
	s.running = true
	s.bindAddr = bindHost
	s.actualPort = actualPort

	go func() {
		_ = srv.Serve(ln)
	}()

	return s.statusLocked(), nil
}

// Stop gracefully shuts down the HTTP server and invalidates active browser sessions.
func (s *FileServer) Stop(ctx context.Context) error {
	s.mu.Lock()
	if !s.running || s.httpServer == nil {
		s.running = false
		s.mu.Unlock()
		return nil
	}
	srv := s.httpServer
	s.running = false
	s.httpServer = nil
	s.listener = nil
	s.mu.Unlock()

	s.sessions.RevokeAll()
	return srv.Shutdown(ctx)
}

// GetStatus returns the current server status and connection URLs.
func (s *FileServer) GetStatus() Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return *s.statusLocked()
}

func (s *FileServer) statusLocked() *Status {
	cfg := s.cfgMgr.Get()
	port := cfg.Port
	if s.running && s.actualPort > 0 {
		port = s.actualPort
	}

	localURL := fmt.Sprintf("http://127.0.0.1:%d", port)
	lanIPs := DiscoverPrivateLANIPs()
	lanURLs := make([]string, 0, len(lanIPs))
	if cfg.AllowLAN {
		for _, ip := range lanIPs {
			lanURLs = append(lanURLs, fmt.Sprintf("http://%s:%d", ip, port))
		}
	}

	bindAddr := "127.0.0.1"
	if s.running {
		bindAddr = s.bindAddr
	} else if cfg.AllowLAN {
		bindAddr = "0.0.0.0"
	}

	return &Status{
		Running:        s.running,
		BindAddress:    bindAddr,
		Port:           port,
		AllowLAN:       cfg.AllowLAN,
		LocalURL:       localURL,
		LANURLs:        lanURLs,
		StorageDir:     cfg.StorageDir,
		OwnerReady:     s.cfgMgr.IsReady(),
		MaxUploadBytes: cfg.MaxUploadBytes,
	}
}

// DiscoverPrivateLANIPs returns active IPv4 addresses on private RFC 1918 networks.
func DiscoverPrivateLANIPs() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var ips []string
	seen := make(map[string]bool)

	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}
			if ip == nil {
				continue
			}
			ip4 := ip.To4()
			if ip4 == nil {
				continue
			}
			if isPrivateLANIP(ip4) {
				s := ip4.String()
				if !seen[s] {
					seen[s] = true
					ips = append(ips, s)
				}
			}
		}
	}
	return ips
}

func isPrivateLANIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// RFC 1918 private ranges: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
	if ip4[0] == 10 {
		return true
	}
	if ip4[0] == 172 && ip4[1] >= 16 && ip4[1] <= 31 {
		return true
	}
	if ip4[0] == 192 && ip4[1] == 168 {
		return true
	}
	return false
}

func extractClientIP(remoteAddr string) net.IP {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	return net.ParseIP(strings.TrimSpace(host))
}

// CheckClientIPAllowed verifies whether a client IP is permitted under current AllowLAN configuration.
func CheckClientIPAllowed(ip net.IP, allowLAN bool) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	if !allowLAN {
		return false
	}
	return isPrivateLANIP(ip)
}

func (s *FileServer) networkGuardMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Reject DELETE or other unsupported destructive methods across all routes
		if r.Method == http.MethodDelete || r.Method == http.MethodPut || r.Method == http.MethodPatch {
			writeJSONError(w, http.StatusMethodNotAllowed, "HomeVault v1 does not allow deleting or overwriting files")
			return
		}

		cfg := s.cfgMgr.Get()
		clientIP := extractClientIP(r.RemoteAddr)
		if !CheckClientIPAllowed(clientIP, cfg.AllowLAN) {
			writeJSONError(w, http.StatusForbidden, "access denied: connection must originate from localhost or an opted-in private home network")
			return
		}

		next.ServeHTTP(w, r)
	})
}

func (s *FileServer) securityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'")
		next.ServeHTTP(w, r)
	})
}

func (s *FileServer) authenticateRequest(r *http.Request, requireCSRF bool) (*auth.Session, error) {
	cookie, err := r.Cookie(auth.SessionCookieName)
	if err != nil || cookie.Value == "" {
		return nil, auth.ErrUnauthorized
	}

	sess, err := s.sessions.ValidateSession(cookie.Value)
	if err != nil {
		return nil, err
	}

	if requireCSRF {
		providedCSRF := r.Header.Get(auth.CSRFHeaderName)
		if err := auth.VerifyCSRF(sess, providedCSRF); err != nil {
			return nil, err
		}
	}

	return sess, nil
}

func (s *FileServer) handleSessionInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	cfg := s.cfgMgr.Get()
	sess, err := s.authenticateRequest(r, false)
	resp := map[string]any{
		"authenticated":  err == nil && sess != nil,
		"ownerReady":     s.cfgMgr.IsReady(),
		"allowLan":       cfg.AllowLAN,
		"maxUploadBytes": cfg.MaxUploadBytes,
		"backupNotice":   "HomeVault stores files in one folder on one computer. It is not a redundant backup system. Keep separate backups of important files.",
	}
	if sess != nil {
		resp["csrfToken"] = sess.CSRFToken
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *FileServer) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	clientIP := "unknown"
	if ip := extractClientIP(r.RemoteAddr); ip != nil {
		clientIP = ip.String()
	}

	if err := s.sessions.CheckRateLimit(clientIP); err != nil {
		writeJSONError(w, http.StatusTooManyRequests, err.Error())
		return
	}

	var body struct {
		Password string `json:"password"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}

	cfg := s.cfgMgr.Get()
	if cfg.PasswordHash == "" || cfg.PasswordSalt == "" {
		writeJSONError(w, http.StatusServiceUnavailable, "owner login has not been configured yet on the host desktop app")
		return
	}

	if err := auth.VerifyPassword(body.Password, cfg.PasswordHash, cfg.PasswordSalt); err != nil {
		s.sessions.RecordLoginResult(clientIP, false)
		writeJSONError(w, http.StatusUnauthorized, "invalid owner password")
		return
	}

	s.sessions.RecordLoginResult(clientIP, true)
	sess, err := s.sessions.CreateSession()
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    sess.Token,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(auth.DefaultSessionTTL.Seconds()),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"authenticated": true,
		"csrfToken":     sess.CSRFToken,
	})
}

func (s *FileServer) handleLogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	sess, err := s.authenticateRequest(r, true)
	if err != nil {
		if errors.Is(err, auth.ErrInvalidCSRF) {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}

	s.sessions.RevokeSession(sess.Token)
	http.SetCookie(w, &http.Cookie{
		Name:     auth.SessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})

	writeJSON(w, http.StatusOK, map[string]any{"authenticated": false})
}

func (s *FileServer) handleListFiles(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if _, err := s.authenticateRequest(r, false); err != nil {
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}

	v := s.GetVault()
	if v == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "storage vault is not initialized")
		return
	}

	relDir := r.URL.Query().Get("dir")
	res, err := v.ListDirectory(relDir)
	if err != nil {
		mapStorageError(w, err)
		return
	}

	writeJSON(w, http.StatusOK, res)
}

func (s *FileServer) handleCreateFolder(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if _, err := s.authenticateRequest(r, true); err != nil {
		if errors.Is(err, auth.ErrInvalidCSRF) {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}

	v := s.GetVault()
	if v == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "storage vault is not initialized")
		return
	}

	var body struct {
		ParentDir string `json:"parentDir"`
		Name      string `json:"name"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}

	createdRel, err := v.CreateSubfolder(body.ParentDir, body.Name)
	if err != nil {
		mapStorageError(w, err)
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"relPath": createdRel,
		"name":    body.Name,
	})
}

func (s *FileServer) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if _, err := s.authenticateRequest(r, true); err != nil {
		if errors.Is(err, auth.ErrInvalidCSRF) {
			writeJSONError(w, http.StatusForbidden, err.Error())
			return
		}
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}

	v := s.GetVault()
	if v == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "storage vault is not initialized")
		return
	}

	// Reject raw path traversal sequences in query string before parsing
	if strings.Contains(strings.ToLower(r.URL.RawQuery), "%2e%2e") || strings.Contains(r.URL.RawQuery, "..") {
		writeJSONError(w, http.StatusForbidden, storage.ErrPathTraversal.Error())
		return
	}

	relDir := r.URL.Query().Get("dir")
	cfg := s.cfgMgr.Get()
	maxUpload := cfg.MaxUploadBytes
	if maxUpload <= 0 {
		maxUpload = config.DefaultMaxUploadBytes
	}

	// Cap total request body (maxUpload + 64 KiB multipart envelope overhead)
	r.Body = http.MaxBytesReader(w, r.Body, maxUpload+64*1024)

	mr, err := r.MultipartReader()
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "expected multipart/form-data upload request")
		return
	}

	var uploaded []*storage.EntryInfo
	var hashes []string

	for {
		part, partErr := mr.NextPart()
		if errors.Is(partErr, io.EOF) {
			break
		}
		if partErr != nil {
			if strings.Contains(strings.ToLower(partErr.Error()), "request body too large") {
				writeJSONError(w, http.StatusRequestEntityTooLarge, storage.ErrFileTooLarge.Error())
				return
			}
			writeJSONError(w, http.StatusBadRequest, storage.ErrUploadInterrupted.Error())
			return
		}

		formName := part.FormName()
		rawFileName := part.FileName()
		if formName != "file" && rawFileName == "" {
			_ = part.Close()
			continue
		}

		// Check if raw Content-Disposition header contains path separators or traversal
		cdHeader := part.Header.Get("Content-Disposition")
		if strings.Contains(cdHeader, "..") || strings.Contains(cdHeader, `/`) || strings.Contains(cdHeader, `\`) {
			_ = part.Close()
			writeJSONError(w, http.StatusBadRequest, storage.ErrInvalidFileName.Error())
			return
		}

		entry, shaHex, saveErr := v.SaveUpload(r.Context(), relDir, rawFileName, part, maxUpload)
		_ = part.Close()
		if saveErr != nil {
			mapStorageError(w, saveErr)
			return
		}

		uploaded = append(uploaded, entry)
		hashes = append(hashes, shaHex)
	}

	if len(uploaded) == 0 {
		writeJSONError(w, http.StatusBadRequest, "no file part found in upload request")
		return
	}

	writeJSON(w, http.StatusCreated, map[string]any{
		"uploaded": uploaded,
		"sha256":   hashes,
	})
}

func (s *FileServer) handleDownload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeJSONError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}

	if _, err := s.authenticateRequest(r, false); err != nil {
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}

	v := s.GetVault()
	if v == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "storage vault is not initialized")
		return
	}

	if strings.Contains(strings.ToLower(r.URL.RawQuery), "%2e%2e") || strings.Contains(r.URL.RawQuery, "..") {
		writeJSONError(w, http.StatusForbidden, storage.ErrPathTraversal.Error())
		return
	}

	relFilePath := r.URL.Query().Get("path")
	file, info, err := v.OpenDownload(relFilePath)
	if err != nil {
		mapStorageError(w, err)
		return
	}
	defer file.Close()

	escapedName := url.PathEscape(info.Name)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"; filename*=UTF-8''%s`, info.Name, escapedName))
	w.Header().Set("Content-Length", fmt.Sprintf("%d", info.Size))
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	buf := make([]byte, storage.StreamBufferSize)
	_, _ = io.CopyBuffer(w, file, buf)
}

func (s *FileServer) handleFrontend(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, http.StatusNotFound, "API endpoint not found")
		return
	}
	if s.uiFS == nil {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("HomeVault File Service Running"))
		return
	}

	cleanPath := strings.TrimPrefix(filepath.ToSlash(filepath.Clean(r.URL.Path)), "/")
	if cleanPath == "" || cleanPath == "." {
		cleanPath = "index.html"
	}

	data, err := fs.ReadFile(s.uiFS, cleanPath)
	if err != nil {
		// Fallback to index.html for SPA navigation
		data, err = fs.ReadFile(s.uiFS, "index.html")
		if err != nil {
			http.NotFound(w, r)
			return
		}
		cleanPath = "index.html"
	}

	ctype := mime.TypeByExtension(filepath.Ext(cleanPath))
	if ctype == "" {
		ctype = http.DetectContentType(data)
	}
	w.Header().Set("Content-Type", ctype)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func mapStorageError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, storage.ErrDuplicateFile):
		writeJSONError(w, http.StatusConflict, err.Error())
	case errors.Is(err, storage.ErrPathTraversal), errors.Is(err, storage.ErrForbiddenDirectory):
		writeJSONError(w, http.StatusForbidden, err.Error())
	case errors.Is(err, storage.ErrFileNotFound):
		writeJSONError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, storage.ErrFileTooLarge):
		writeJSONError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, storage.ErrDiskFull):
		writeJSONError(w, http.StatusInsufficientStorage, err.Error())
	case errors.Is(err, storage.ErrInvalidFileName), errors.Is(err, storage.ErrUploadInterrupted):
		writeJSONError(w, http.StatusBadRequest, err.Error())
	default:
		writeJSONError(w, http.StatusInternalServerError, err.Error())
	}
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]any{
		"error": message,
	})
}
