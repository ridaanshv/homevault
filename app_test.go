package main

import (
	"bytes"
	"crypto/rand"
	"io"
	"io/fs"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homevault/internal/auth"
	"homevault/internal/config"
)

// TestDesktopAppControllerAndEmbeddedUISlice exercises the Wails desktop controller (App)
// end-to-end: launch -> select dedicated storage -> create owner login -> start server ->
// verify embedded React/TS UI is served -> login -> upload dummy file -> download byte-identical -> stop server.
func TestDesktopAppControllerAndEmbeddedUISlice(t *testing.T) {
	baseTmp := t.TempDir()
	cfgPath := filepath.Join(baseTmp, "appdata", "config.json")
	vaultDir := filepath.Join(baseTmp, "MyDedicatedHomeVault")

	cfgMgr, err := config.NewManager(cfgPath)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	subFS, err := fs.Sub(assets, "frontend/dist")
	if err != nil {
		t.Fatalf("fs.Sub embedded frontend/dist: %v", err)
	}

	app := NewApp(cfgMgr, auth.NewSessionManager(time.Hour), subFS)

	// 1. Initial state: neither storage nor owner password configured
	st, err := app.GetDesktopState()
	if err != nil {
		t.Fatalf("GetDesktopState: %v", err)
	}
	if st.OwnerConfigured || st.StorageDir != "" || st.ServerStatus.Running {
		t.Fatalf("unexpected initial state: %+v", st)
	}

	// 2. Attempting to start server before setup must fail cleanly
	if _, err := app.StartServer(); err == nil {
		t.Fatal("expected StartServer to fail before storage and password are configured")
	}

	// 3. Configure dedicated storage directory via App controller
	st, err = app.SetStorageDirectory(vaultDir)
	if err != nil {
		t.Fatalf("SetStorageDirectory: %v", err)
	}
	if st.StorageDir == "" {
		t.Fatal("expected StorageDir to be set")
	}

	// 4. Create owner login password via App controller
	st, err = app.SetupOwnerPassword("", "StudentVault2026!")
	if err != nil {
		t.Fatalf("SetupOwnerPassword: %v", err)
	}
	if !st.OwnerConfigured {
		t.Fatal("expected OwnerConfigured=true")
	}

	// 5. Pick a free ephemeral port and verify localhost-only default
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen free port: %v", err)
	}
	freePort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	st, err = app.SetNetworkMode(false, freePort)
	if err != nil {
		t.Fatalf("SetNetworkMode: %v", err)
	}

	// 6. Start server via App controller
	st, err = app.StartServer()
	if err != nil {
		t.Fatalf("StartServer: %v", err)
	}
	defer func() {
		_, _ = app.StopServer()
	}()
	if !st.ServerStatus.Running || st.ServerStatus.BindAddress != "127.0.0.1" {
		t.Fatalf("expected running server on 127.0.0.1, got %+v", st.ServerStatus)
	}

	// 7. Verify embedded React/TypeScript index.html is served at /
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Jar: jar, Timeout: 10 * time.Second}

	uiResp, err := client.Get(st.ServerStatus.LocalURL + "/")
	if err != nil {
		t.Fatalf("GET / failed: %v", err)
	}
	uiBytes, _ := io.ReadAll(uiResp.Body)
	_ = uiResp.Body.Close()
	if uiResp.StatusCode != http.StatusOK || !strings.Contains(string(uiBytes), "HomeVault") {
		t.Fatalf("expected embedded HomeVault UI HTML, got status=%d body=%s", uiResp.StatusCode, string(uiBytes))
	}

	// 8. Authenticate, upload dummy file, and download verifying byte identity
	loginResp, err := client.Post(
		st.ServerStatus.LocalURL+"/api/v1/login",
		"application/json",
		strings.NewReader(`{"password":"StudentVault2026!"}`),
	)
	if err != nil || loginResp.StatusCode != http.StatusOK {
		t.Fatalf("login failed: err=%v status=%v", err, loginResp)
	}
	loginBody, _ := io.ReadAll(loginResp.Body)
	_ = loginResp.Body.Close()

	// Extract csrfToken
	csrfStart := strings.Index(string(loginBody), `"csrfToken":"`)
	if csrfStart == -1 {
		t.Fatalf("missing csrfToken in %s", string(loginBody))
	}
	csrfRest := string(loginBody)[csrfStart+len(`"csrfToken":"`):]
	csrfToken := csrfRest[:strings.Index(csrfRest, `"`)]

	dummy := make([]byte, 90*1024+17)
	_, _ = rand.Read(dummy)

	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)
	fw, _ := mw.CreateFormFile("file", "desktop-slice.dat")
	_, _ = fw.Write(dummy)
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, st.ServerStatus.LocalURL+"/api/v1/upload", &bodyBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set(auth.CSRFHeaderName, csrfToken)
	upResp, err := client.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: err=%v status=%v", err, upResp)
	}
	_ = upResp.Body.Close()

	dlResp, err := client.Get(st.ServerStatus.LocalURL + "/api/v1/download?path=desktop-slice.dat")
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download failed: err=%v status=%v", err, dlResp)
	}
	downloaded, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if !bytes.Equal(downloaded, dummy) {
		t.Fatal("downloaded bytes do not match uploaded bytes")
	}

	// 9. Stop server via App controller
	st, err = app.StopServer()
	if err != nil {
		t.Fatalf("StopServer: %v", err)
	}
	if st.ServerStatus.Running {
		t.Fatal("expected server to be stopped")
	}
}
