package server_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"homevault/internal/auth"
	"homevault/internal/config"
	"homevault/internal/server"
	"homevault/internal/storage"
)

// TestMilestone1_VerticalSlice verifies the core vertical slice:
// configure dedicated storage -> set owner password -> start localhost server ->
// login -> upload dummy file -> list -> download and verify byte-for-byte SHA-256 identity -> clean stop.
func TestMilestone1_VerticalSlice(t *testing.T) {
	baseTmp := t.TempDir()
	cfgPath := filepath.Join(baseTmp, "appdata", "config.json")
	vaultDir := filepath.Join(baseTmp, "DedicatedVault")

	cfgMgr, err := config.NewManager(cfgPath)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}

	canonicalVault, err := storage.ValidateDedicatedDirectory(vaultDir, filepath.Dir(cfgPath))
	if err != nil {
		t.Fatalf("ValidateDedicatedDirectory failed: %v", err)
	}

	hashB64, saltB64, err := auth.HashPassword("CorrectHorseBattery99!")
	if err != nil {
		t.Fatalf("HashPassword failed: %v", err)
	}

	err = cfgMgr.Update(func(c *config.Config) error {
		c.StorageDir = canonicalVault
		c.PasswordHash = hashB64
		c.PasswordSalt = saltB64
		c.Port = 0 // Let OS assign free localhost port
		c.AllowLAN = false
		return nil
	})
	if err != nil {
		t.Fatalf("cfgMgr.Update failed: %v", err)
	}

	// Note: config.Update normalizes Port <= 0 to DefaultPort; let's pick a free ephemeral port explicitly for test isolation
	freePort := getFreePort(t)
	_ = cfgMgr.Update(func(c *config.Config) error {
		c.Port = freePort
		return nil
	})

	sessions := auth.NewSessionManager(time.Hour)
	srv := server.NewFileServer(cfgMgr, sessions, nil)

	status, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if stopErr := srv.Stop(ctx); stopErr != nil {
			t.Errorf("clean server shutdown failed: %v", stopErr)
		}
	}()

	if !status.Running || status.BindAddress != "127.0.0.1" {
		t.Fatalf("expected running server bound to 127.0.0.1, got %+v", status)
	}

	client := newCookieClient(t)
	csrfToken := loginOwner(t, client, status.LocalURL, "CorrectHorseBattery99!")

	// Generate a 256 KiB random dummy payload (spanning multiple 64 KiB streaming buffers)
	dummyBytes := make([]byte, 256*1024+321)
	if _, err := rand.Read(dummyBytes); err != nil {
		t.Fatalf("generate dummy bytes: %v", err)
	}
	expectedHash := sha256Hex(dummyBytes)

	resp, body := uploadMultipartFile(t, client, status.LocalURL, "", "lecture-notes.bin", dummyBytes, csrfToken)
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created on upload, got %d: %s", resp.StatusCode, string(body))
	}

	// Verify listing shows the uploaded file
	listReq, _ := http.NewRequest(http.MethodGet, status.LocalURL+"/api/v1/files", nil)
	listResp, err := client.Do(listReq)
	if err != nil {
		t.Fatalf("list request failed: %v", err)
	}
	defer listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on list, got %d", listResp.StatusCode)
	}
	var listing storage.ListingResult
	if err := json.NewDecoder(listResp.Body).Decode(&listing); err != nil {
		t.Fatalf("decode listing: %v", err)
	}
	if len(listing.Entries) != 1 || listing.Entries[0].Name != "lecture-notes.bin" || listing.Entries[0].Size != int64(len(dummyBytes)) {
		t.Fatalf("unexpected listing entries: %+v", listing.Entries)
	}

	// Download and verify byte-identical content
	dlReq, _ := http.NewRequest(http.MethodGet, status.LocalURL+"/api/v1/download?path=lecture-notes.bin", nil)
	dlResp, err := client.Do(dlReq)
	if err != nil {
		t.Fatalf("download request failed: %v", err)
	}
	defer dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 OK on download, got %d", dlResp.StatusCode)
	}
	downloadedBytes, err := io.ReadAll(dlResp.Body)
	if err != nil {
		t.Fatalf("read downloaded bytes: %v", err)
	}

	actualHash := sha256Hex(downloadedBytes)
	if actualHash != expectedHash || !bytes.Equal(downloadedBytes, dummyBytes) {
		t.Fatalf("downloaded file mismatch! expected SHA-256 %s, got %s", expectedHash, actualHash)
	}
}

// TestForbiddenStorageDirectories verifies that drive roots, Windows system directories,
// the user home root, and existing personal folders (Documents, Desktop, Downloads, etc.) are rejected.
func TestForbiddenStorageDirectories(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("UserHomeDir: %v", err)
	}
	vol := filepath.VolumeName(home)
	if vol == "" {
		vol = "C:"
	}

	forbiddenPaths := []string{
		"",
		vol + `\`,
		`C:\`,
		`C:\Windows`,
		`C:\Windows\System32`,
		`C:\Program Files`,
		`C:\ProgramData`,
		home,
		filepath.Join(home, "Desktop"),
		filepath.Join(home, "Documents"),
		filepath.Join(home, "Documents", "Subfolder"),
		filepath.Join(home, "Downloads"),
		filepath.Join(home, "Pictures"),
		filepath.Join(home, "Music"),
		filepath.Join(home, "Videos"),
		filepath.Join(home, "OneDrive"),
		filepath.Join(home, "AppData"),
		filepath.Join(home, "AppData", "Local", "HomeVault"),
	}

	for _, p := range forbiddenPaths {
		if _, err := storage.ValidateDedicatedDirectory(p); err == nil {
			t.Errorf("expected forbidden directory %q to be rejected, but it was accepted", p)
		} else if !errors.Is(err, storage.ErrForbiddenDirectory) {
			t.Errorf("expected ErrForbiddenDirectory for %q, got: %v", p, err)
		}
	}
}

// TestAuthenticationCSRFAndRateLimiting verifies unauthorized rejection, CSRF protection, and login lockout.
func TestAuthenticationCSRFAndRateLimiting(t *testing.T) {
	srv, baseURL, _ := setupTestServer(t, "VaultPass123!", 10*1024*1024)

	unauthClient := newCookieClient(t)

	// 1. Unauthenticated list, upload, download, and folder creation must return 401
	for _, endpoint := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/files"},
		{http.MethodGet, "/api/v1/download?path=test.txt"},
		{http.MethodPost, "/api/v1/folders"},
		{http.MethodPost, "/api/v1/upload"},
	} {
		req, _ := http.NewRequest(endpoint.method, baseURL+endpoint.path, nil)
		resp, err := unauthClient.Do(req)
		if err != nil {
			t.Fatalf("request %s failed: %v", endpoint.path, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 Unauthorized for %s %s, got %d", endpoint.method, endpoint.path, resp.StatusCode)
		}
	}

	// 2.DELETE method must be rejected with 405 Method Not Allowed
	delReq, _ := http.NewRequest(http.MethodDelete, baseURL+"/api/v1/files", nil)
	delResp, err := unauthClient.Do(delReq)
	if err != nil {
		t.Fatalf("delete request failed: %v", err)
	}
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("expected 405 Method Not Allowed on DELETE, got %d", delResp.StatusCode)
	}

	// 3. Authenticated session without CSRF token must fail on state-changing POST routes (403 Forbidden)
	authClient := newCookieClient(t)
	csrfToken := loginOwner(t, authClient, baseURL, "VaultPass123!")

	noCSRFUploadResp, _ := uploadMultipartFile(t, authClient, baseURL, "", "csrf-check.txt", []byte("hello"), "")
	if noCSRFUploadResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden when CSRF token is missing, got %d", noCSRFUploadResp.StatusCode)
	}

	okUploadResp, _ := uploadMultipartFile(t, authClient, baseURL, "", "csrf-check.txt", []byte("hello"), csrfToken)
	if okUploadResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created with valid CSRF token, got %d", okUploadResp.StatusCode)
	}

	// 4. Brute-force login rate limiting (5 failures -> 429 Too Many Requests)
	bruteClient := newCookieClient(t)
	for i := 1; i <= auth.MaxFailedAttempts; i++ {
		payload := strings.NewReader(`{"password":"WrongPassword!"}`)
		resp, err := bruteClient.Post(baseURL+"/api/v1/login", "application/json", payload)
		if err != nil {
			t.Fatalf("login attempt %d failed: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401 Unauthorized, got %d", i, resp.StatusCode)
		}
	}

	// 6th attempt even with the right password must be rate-limited (429)
	lockedPayload := strings.NewReader(`{"password":"VaultPass123!"}`)
	lockedResp, err := bruteClient.Post(baseURL+"/api/v1/login", "application/json", lockedPayload)
	if err != nil {
		t.Fatalf("locked login request failed: %v", err)
	}
	_ = lockedResp.Body.Close()
	if lockedResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 Too Many Requests after %d failed logins, got %d", auth.MaxFailedAttempts, lockedResp.StatusCode)
	}

	_ = srv
}

// TestDuplicateRejectionAndNoOverwrite verifies that uploading a file with an existing name
// returns 409 Conflict and preserves the original file's exact bytes.
func TestDuplicateRejectionAndNoOverwrite(t *testing.T) {
	_, baseURL, _ := setupTestServer(t, "VaultPass123!", 10*1024*1024)
	client := newCookieClient(t)
	csrf := loginOwner(t, client, baseURL, "VaultPass123!")

	originalContent := []byte("original-immutable-data-v1")
	secondContent := []byte("attempted-overwrite-data-v2")

	resp1, _ := uploadMultipartFile(t, client, baseURL, "", "important.txt", originalContent, csrf)
	if resp1.StatusCode != http.StatusCreated {
		t.Fatalf("first upload failed with %d", resp1.StatusCode)
	}

	resp2, body2 := uploadMultipartFile(t, client, baseURL, "", "important.txt", secondContent, csrf)
	if resp2.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict on duplicate upload, got %d: %s", resp2.StatusCode, string(body2))
	}

	// Download and confirm the original bytes are untouched
	dlResp, err := client.Get(baseURL + "/api/v1/download?path=important.txt")
	if err != nil {
		t.Fatalf("download failed: %v", err)
	}
	defer dlResp.Body.Close()
	gotBytes, _ := io.ReadAll(dlResp.Body)
	if !bytes.Equal(gotBytes, originalContent) {
		t.Fatalf("original file was modified! expected %q, got %q", string(originalContent), string(gotBytes))
	}
}

// TestPathTraversalAndSymlinkJunctionEscape verifies that path traversal sequences ("..", "%2e%2e", backslashes, reserved names)
// and NTFS junctions / symbolic links pointing outside the vault are blocked.
func TestPathTraversalAndSymlinkJunctionEscape(t *testing.T) {
	srv, baseURL, vaultDir := setupTestServer(t, "VaultPass123!", 10*1024*1024)
	client := newCookieClient(t)
	csrf := loginOwner(t, client, baseURL, "VaultPass123!")

	// Create a secret file outside the vault directory
	outsideDir := t.TempDir()
	secretOutsideFile := filepath.Join(outsideDir, "outside-secret.txt")
	if err := os.WriteFile(secretOutsideFile, []byte("top-secret-outside-vault"), 0600); err != nil {
		t.Fatalf("write outside file: %v", err)
	}

	// 1. Test traversal paths in download and list endpoints
	traversalQueries := []string{
		"../outside-secret.txt",
		"..\\outside-secret.txt",
		"%2e%2e/outside-secret.txt",
		"sub/../../outside-secret.txt",
		".homevault_staging/test.part",
	}
	for _, q := range traversalQueries {
		dlResp, err := client.Get(baseURL + "/api/v1/download?path=" + q)
		if err != nil {
			t.Fatalf("GET download traversal %q: %v", q, err)
		}
		_ = dlResp.Body.Close()
		if dlResp.StatusCode != http.StatusForbidden && dlResp.StatusCode != http.StatusBadRequest {
			t.Fatalf("expected 403/400 for download traversal %q, got %d", q, dlResp.StatusCode)
		}
	}

	// 2. Test reserved Windows filenames and path traversal in uploaded filenames
	badNames := []string{
		"../escape.txt",
		"..\\escape.txt",
		"CON.txt",
		"NUL",
		"COM1.log",
		".homevault_staging",
		"trailingdot.",
	}
	for _, badName := range badNames {
		resp, _ := uploadMultipartFile(t, client, baseURL, "", badName, []byte("test"), csrf)
		if resp.StatusCode != http.StatusBadRequest && resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 400/403 for unsafe upload filename %q, got %d", badName, resp.StatusCode)
		}
	}

	// 3. Create an NTFS directory junction (works without admin rights on Windows) or symlink inside vault pointing to outsideDir
	junctionPath := filepath.Join(vaultDir, "escaped_link")
	createdLink := false
	if err := os.Symlink(outsideDir, junctionPath); err == nil {
		createdLink = true
	} else {
		// Fallback to Windows mklink /J (NTFS directory junction does not require elevation on Windows 10/11)
		cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junctionPath, outsideDir)
		if out, jErr := cmd.CombinedOutput(); jErr == nil {
			createdLink = true
		} else {
			t.Logf("note: neither symlink nor junction could be created (%v: %s)", jErr, string(out))
		}
	}

	if createdLink {
		defer os.Remove(junctionPath)

		// Attempting to download through the link/junction must be blocked with 403 Forbidden
		escResp, err := client.Get(baseURL + "/api/v1/download?path=escaped_link/outside-secret.txt")
		if err != nil {
			t.Fatalf("escape download request failed: %v", err)
		}
		_ = escResp.Body.Close()
		if escResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden when traversing symlink/junction outside vault, got %d", escResp.StatusCode)
		}

		// Attempting to upload into the link/junction must be blocked with 403 Forbidden
		upResp, _ := uploadMultipartFile(t, client, baseURL, "escaped_link", "pwn.txt", []byte("no"), csrf)
		if upResp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 Forbidden when uploading into symlink/junction outside vault, got %d", upResp.StatusCode)
		}
	}

	_ = srv
}

// TestInterruptedUploadSizeLimitAndFullDisk verifies:
// 1) Interrupted uploads leave zero partial files in vault or staging.
// 2) Uploads exceeding MaxUploadBytes are rejected with 413 Request Entity Too Large.
// 3) Uploads exceeding vault storage capacity are rejected with 507 Insufficient Storage and cleaned up.
func TestInterruptedUploadSizeLimitAndFullDisk(t *testing.T) {
	// Configure max upload size of 128 KiB
	srv, baseURL, vaultDir := setupTestServer(t, "VaultPass123!", 128*1024)
	client := newCookieClient(t)
	csrf := loginOwner(t, client, baseURL, "VaultPass123!")

	// 1. Simulate an interrupted upload by declaring a multipart body and closing the connection mid-stream
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		part, err := mw.CreateFormFile("file", "interrupted-video.mp4")
		if err == nil {
			_, _ = part.Write(bytes.Repeat([]byte("A"), 32*1024))
		}
		// Close pipe without writing closing multipart boundary -> triggers io.ErrUnexpectedEOF on server
		_ = pw.CloseWithError(io.ErrUnexpectedEOF)
	}()

	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/v1/upload", pr)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set(auth.CSRFHeaderName, csrf)
	intResp, err := client.Do(req)
	if err == nil {
		_ = intResp.Body.Close()
		if intResp.StatusCode == http.StatusCreated {
			t.Fatalf("expected interrupted upload to fail, but got 201 Created")
		}
	}

	// Verify neither interrupted-video.mp4 nor any .part file exists on disk
	if _, err := os.Stat(filepath.Join(vaultDir, "interrupted-video.mp4")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("interrupted file should not exist in vault root")
	}
	stagingEntries, _ := os.ReadDir(filepath.Join(vaultDir, storage.StagingDirName))
	if len(stagingEntries) != 0 {
		t.Fatalf("expected 0 staging files after interrupted upload, found %d", len(stagingEntries))
	}

	// 2. Upload exceeding MaxUploadBytes (200 KiB > 128 KiB limit) -> 413 Request Entity Too Large
	oversized := bytes.Repeat([]byte("B"), 200*1024)
	overResp, _ := uploadMultipartFile(t, client, baseURL, "", "too-big.bin", oversized, csrf)
	if overResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 Request Entity Too Large for oversized upload, got %d", overResp.StatusCode)
	}

	// 3. Simulate full disk / vault capacity limit (cap total vault to 40 KiB, then upload 60 KiB)
	srv.GetVault().SetMaxVaultBytes(40 * 1024)
	fullPayload := bytes.Repeat([]byte("C"), 60*1024)
	fullResp, _ := uploadMultipartFile(t, client, baseURL, "", "disk-full.bin", fullPayload, csrf)
	if fullResp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage when vault quota is full, got %d", fullResp.StatusCode)
	}
	stagingEntriesAfterFull, _ := os.ReadDir(filepath.Join(vaultDir, storage.StagingDirName))
	if len(stagingEntriesAfterFull) != 0 {
		t.Fatalf("expected 0 staging files after full-disk rejection, found %d", len(stagingEntriesAfterFull))
	}
}

// TestNetworkGuardAndRestartPersistence verifies localhost vs LAN opt-in IP checks
// and confirms config, owner credentials, subfolders, and files persist across a full restart.
func TestNetworkGuardAndRestartPersistence(t *testing.T) {
	// 1. Verify IP allowlist logic for localhost vs private RFC 1918 LAN vs public internet IPs
	loopback := net.ParseIP("127.0.0.1")
	lanIP1 := net.ParseIP("192.168.1.45")
	lanIP2 := net.ParseIP("10.0.0.12")
	lanIP3 := net.ParseIP("172.20.5.9")
	publicIP := net.ParseIP("8.8.8.8")

	if !server.CheckClientIPAllowed(loopback, false) {
		t.Fatal("loopback must be allowed when allowLAN is false")
	}
	if server.CheckClientIPAllowed(lanIP1, false) {
		t.Fatal("LAN IP must be blocked when allowLAN is false")
	}
	if !server.CheckClientIPAllowed(lanIP1, true) || !server.CheckClientIPAllowed(lanIP2, true) || !server.CheckClientIPAllowed(lanIP3, true) {
		t.Fatal("RFC 1918 private LAN IPs must be allowed when allowLAN is true")
	}
	if server.CheckClientIPAllowed(publicIP, false) || server.CheckClientIPAllowed(publicIP, true) {
		t.Fatal("public internet IP must never be allowed")
	}

	// 2. Test full server restart persistence
	baseTmp := t.TempDir()
	cfgPath := filepath.Join(baseTmp, "appdata", "config.json")
	vaultDir := filepath.Join(baseTmp, "PersistentVault")

	cfgMgr1, err := config.NewManager(cfgPath)
	if err != nil {
		t.Fatalf("NewManager 1: %v", err)
	}
	canonVault, err := storage.ValidateDedicatedDirectory(vaultDir, filepath.Dir(cfgPath))
	if err != nil {
		t.Fatalf("ValidateDedicatedDirectory: %v", err)
	}
	hash, salt, _ := auth.HashPassword("PersistPass88!")
	port1 := getFreePort(t)
	_ = cfgMgr1.Update(func(c *config.Config) error {
		c.StorageDir = canonVault
		c.PasswordHash = hash
		c.PasswordSalt = salt
		c.Port = port1
		c.AllowLAN = true
		return nil
	})

	srv1 := server.NewFileServer(cfgMgr1, auth.NewSessionManager(time.Hour), nil)
	st1, err := srv1.Start()
	if err != nil {
		t.Fatalf("srv1.Start: %v", err)
	}

	client1 := newCookieClient(t)
	csrf1 := loginOwner(t, client1, st1.LocalURL, "PersistPass88!")

	// Create a subfolder and upload a file inside it
	folderPayload := strings.NewReader(`{"parentDir":"","name":"Semesters"}`)
	folderReq, _ := http.NewRequest(http.MethodPost, st1.LocalURL+"/api/v1/folders", folderPayload)
	folderReq.Header.Set("Content-Type", "application/json")
	folderReq.Header.Set(auth.CSRFHeaderName, csrf1)
	folderResp, err := client1.Do(folderReq)
	if err != nil || folderResp.StatusCode != http.StatusCreated {
		t.Fatalf("create subfolder failed: err=%v, status=%v", err, folderResp)
	}
	_ = folderResp.Body.Close()

	fileBytes := []byte("persisted-across-restart-2026")
	upResp, _ := uploadMultipartFile(t, client1, st1.LocalURL, "Semesters", "syllabus.txt", fileBytes, csrf1)
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload into subfolder failed: %d", upResp.StatusCode)
	}

	// Stop server 1 cleanly
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv1.Stop(ctx); err != nil {
		t.Fatalf("srv1.Stop: %v", err)
	}

	// Simulate fresh application launch loading from the same configPath
	cfgMgr2, err := config.NewManager(cfgPath)
	if err != nil {
		t.Fatalf("NewManager 2: %v", err)
	}
	if !cfgMgr2.IsReady() || !cfgMgr2.Get().AllowLAN {
		t.Fatalf("expected persisted config to be ready with AllowLAN=true, got %+v", cfgMgr2.Get())
	}

	port2 := getFreePort(t)
	_ = cfgMgr2.Update(func(c *config.Config) error {
		c.Port = port2
		return nil
	})

	srv2 := server.NewFileServer(cfgMgr2, auth.NewSessionManager(time.Hour), nil)
	st2, err := srv2.Start()
	if err != nil {
		t.Fatalf("srv2.Start: %v", err)
	}
	defer func() {
		c2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel2()
		_ = srv2.Stop(c2)
	}()

	client2 := newCookieClient(t)
	_ = loginOwner(t, client2, st2.LocalURL, "PersistPass88!")

	dlResp, err := client2.Get(st2.LocalURL + "/api/v1/download?path=Semesters/syllabus.txt")
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download after restart failed: err=%v, status=%v", err, dlResp)
	}
	defer dlResp.Body.Close()
	got, _ := io.ReadAll(dlResp.Body)
	if !bytes.Equal(got, fileBytes) {
		t.Fatalf("persisted file content mismatch after restart")
	}
}

// --- Test Helpers ---

func setupTestServer(t *testing.T, password string, maxUploadBytes int64) (*server.FileServer, string, string) {
	t.Helper()
	baseTmp := t.TempDir()
	cfgPath := filepath.Join(baseTmp, "appdata", "config.json")
	vaultDir := filepath.Join(baseTmp, "VaultData")

	cfgMgr, err := config.NewManager(cfgPath)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	canonVault, err := storage.ValidateDedicatedDirectory(vaultDir, filepath.Dir(cfgPath))
	if err != nil {
		t.Fatalf("ValidateDedicatedDirectory: %v", err)
	}
	hash, salt, err := auth.HashPassword(password)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	port := getFreePort(t)
	if err := cfgMgr.Update(func(c *config.Config) error {
		c.StorageDir = canonVault
		c.PasswordHash = hash
		c.PasswordSalt = salt
		c.Port = port
		c.AllowLAN = false
		c.MaxUploadBytes = maxUploadBytes
		return nil
	}); err != nil {
		t.Fatalf("Update config: %v", err)
	}

	srv := server.NewFileServer(cfgMgr, auth.NewSessionManager(time.Hour), nil)
	st, err := srv.Start()
	if err != nil {
		t.Fatalf("srv.Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Stop(ctx)
	})
	return srv, st.LocalURL, canonVault
}

func getFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("getFreePort: %v", err)
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port
}

func newCookieClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("cookiejar: %v", err)
	}
	return &http.Client{
		Jar:     jar,
		Timeout: 15 * time.Second,
	}
}

func loginOwner(t *testing.T, client *http.Client, baseURL, password string) string {
	t.Helper()
	payload := fmt.Sprintf(`{"password":%q}`, password)
	resp, err := client.Post(baseURL+"/api/v1/login", "application/json", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("login POST failed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 OK on login, got %d: %s", resp.StatusCode, string(b))
	}
	var res struct {
		Authenticated bool   `json:"authenticated"`
		CSRFToken     string `json:"csrfToken"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&res); err != nil {
		t.Fatalf("decode login response: %v", err)
	}
	if !res.Authenticated || res.CSRFToken == "" {
		t.Fatalf("expected authenticated session with csrfToken, got %+v", res)
	}
	return res.CSRFToken
}

func uploadMultipartFile(t *testing.T, client *http.Client, baseURL, relDir, fileName string, content []byte, csrfToken string) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)

	// Use custom header so we can also test raw filenames containing "../" or "\" without filepath.Base stripping them on the client side
	h := make(map[string][]string)
	h["Content-Disposition"] = []string{fmt.Sprintf(`form-data; name="file"; filename="%s"`, fileName)}
	h["Content-Type"] = []string{"application/octet-stream"}
	part, err := mw.CreatePart(h)
	if err != nil {
		t.Fatalf("CreatePart: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("write part content: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}

	targetURL := baseURL + "/api/v1/upload"
	if relDir != "" {
		targetURL += "?dir=" + relDir
	}

	req, err := http.NewRequest(http.MethodPost, targetURL, &buf)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if csrfToken != "" {
		req.Header.Set(auth.CSRFHeaderName, csrfToken)
	}

	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("upload request failed: %v", err)
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(resp.Body)
	return resp, respBody
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
