package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	StagingDirName   = ".homevault_staging"
	StreamBufferSize = 64 * 1024 // 64 KiB bounded streaming buffer
)

var (
	ErrForbiddenDirectory = errors.New("selected path is a forbidden system, drive-root, or personal directory; please choose a dedicated folder")
	ErrPathTraversal      = errors.New("access outside the dedicated storage directory is forbidden")
	ErrInvalidFileName    = errors.New("invalid or unsafe file or folder name")
	ErrDuplicateFile      = errors.New("a file or folder with this name already exists; HomeVault does not overwrite existing files")
	ErrFileNotFound       = errors.New("requested file or folder does not exist")
	ErrFileTooLarge       = errors.New("upload exceeds the maximum allowed file size")
	ErrDiskFull           = errors.New("insufficient storage space available in vault")
	ErrUploadInterrupted  = errors.New("upload stream was interrupted before completion")
)

var windowsReservedNames = map[string]bool{
	"CON": true, "PRN": true, "AUX": true, "NUL": true,
	"COM1": true, "COM2": true, "COM3": true, "COM4": true, "COM5": true,
	"COM6": true, "COM7": true, "COM8": true, "COM9": true,
	"LPT1": true, "LPT2": true, "LPT3": true, "LPT4": true, "LPT5": true,
	"LPT6": true, "LPT7": true, "LPT8": true, "LPT9": true,
}

// EntryInfo describes a single file or subfolder inside the vault.
type EntryInfo struct {
	Name      string `json:"name"`
	RelPath   string `json:"relPath"`
	IsDir     bool   `json:"isDir"`
	Size      int64  `json:"size"`
	ModTime   string `json:"modTime"`
	Extension string `json:"extension,omitempty"`
}

// VaultStats summarizes storage usage inside the dedicated directory.
type VaultStats struct {
	TotalFiles int            `json:"totalFiles"`
	TotalDirs  int            `json:"totalDirs"`
	TotalBytes int64          `json:"totalBytes"`
	ByCategory map[string]int64 `json:"byCategory"`
}

// ListingResult contains the contents of a directory and overall vault statistics.
type ListingResult struct {
	CurrentDir string      `json:"currentDir"`
	Entries    []EntryInfo `json:"entries"`
	Stats      VaultStats  `json:"stats"`
}

// Vault manages safe file operations strictly inside a validated dedicated storage directory.
type Vault struct {
	mu            sync.Mutex
	rootDir       string
	canonicalRoot string
	maxVaultBytes int64 // Optional quota for testing full-disk behavior (0 = unlimited)
}

// ValidateDedicatedDirectory verifies that dirPath is safe to use as a dedicated HomeVault folder.
// It creates the directory if it does not yet exist (provided its parent is valid) and returns its canonical path.
func ValidateDedicatedDirectory(dirPath string, extraForbidden ...string) (string, error) {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" {
		return "", fmt.Errorf("%w: path cannot be empty", ErrForbiddenDirectory)
	}

	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrForbiddenDirectory, err)
	}
	cleanPath := filepath.Clean(absPath)

	// 1. Reject UNC or missing volume on Windows if no drive letter is present
	vol := filepath.VolumeName(cleanPath)
	if vol == "" || strings.HasPrefix(vol, `\\`) {
		return "", fmt.Errorf("%w: must be a local drive folder with a drive letter", ErrForbiddenDirectory)
	}

	// 2. Reject drive roots (e.g. C:\, D:\)
	rootOfDrive := vol + string(filepath.Separator)
	if strings.EqualFold(cleanPath, vol) || strings.EqualFold(cleanPath, rootOfDrive) {
		return "", fmt.Errorf("%w: never use an entire drive (%s)", ErrForbiddenDirectory, rootOfDrive)
	}

	// 3. Evaluate symlinks on the deepest existing ancestor to prevent symlink bypass
	resolvedCandidate, err := evalDeepestExisting(cleanPath)
	if err != nil {
		return "", fmt.Errorf("%w: cannot resolve path: %v", ErrForbiddenDirectory, err)
	}

	if err := checkForbiddenTargets(cleanPath, extraForbidden...); err != nil {
		return "", err
	}
	if !strings.EqualFold(cleanPath, resolvedCandidate) {
		if err := checkForbiddenTargets(resolvedCandidate, extraForbidden...); err != nil {
			return "", err
		}
	}

	// Create the dedicated directory if it doesn't exist yet
	if err := os.MkdirAll(cleanPath, 0700); err != nil {
		return "", fmt.Errorf("create dedicated directory: %w", err)
	}

	canonical, err := filepath.EvalSymlinks(cleanPath)
	if err != nil {
		return "", fmt.Errorf("resolve canonical storage directory: %w", err)
	}
	canonical = filepath.Clean(canonical)

	// Re-verify canonical path after creation
	if err := checkForbiddenTargets(canonical, extraForbidden...); err != nil {
		return "", err
	}

	return canonical, nil
}

func checkForbiddenTargets(target string, extraForbidden ...string) error {
	clean := filepath.Clean(target)
	vol := filepath.VolumeName(clean)
	rootOfDrive := vol + string(filepath.Separator)

	if strings.EqualFold(clean, vol) || strings.EqualFold(clean, rootOfDrive) {
		return fmt.Errorf("%w: drive root (%s) is not allowed", ErrForbiddenDirectory, rootOfDrive)
	}

	// Reject top-level system trees on any drive
	systemTrees := []string{
		filepath.Join(rootOfDrive, "Windows"),
		filepath.Join(rootOfDrive, "Program Files"),
		filepath.Join(rootOfDrive, "Program Files (x86)"),
		filepath.Join(rootOfDrive, "ProgramData"),
		filepath.Join(rootOfDrive, "$Recycle.Bin"),
		filepath.Join(rootOfDrive, "System Volume Information"),
		filepath.Join(rootOfDrive, "Recovery"),
		filepath.Join(rootOfDrive, "PerfLogs"),
	}
	for _, sysDir := range systemTrees {
		if isSameOrSubpath(clean, sysDir) {
			return fmt.Errorf("%w: system directory (%s) is not allowed", ErrForbiddenDirectory, sysDir)
		}
	}

	// Reject C:\Users exact directory
	usersRoot := filepath.Join(rootOfDrive, "Users")
	if strings.EqualFold(clean, usersRoot) {
		return fmt.Errorf("%w: Users root directory is not allowed", ErrForbiddenDirectory)
	}

	// Check user home and existing personal folders
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		homeClean := filepath.Clean(home)
		// Exact user profile root (e.g., C:\Users\alice) is forbidden
		if strings.EqualFold(clean, homeClean) {
			return fmt.Errorf("%w: user home root (%s) cannot be used directly", ErrForbiddenDirectory, homeClean)
		}

		personalFolders := []string{
			"Desktop",
			"Documents",
			"Downloads",
			"Pictures",
			"Music",
			"Videos",
			"OneDrive",
			"Favorites",
			"Saved Games",
			"Contacts",
			"Links",
			"Searches",
		}
		for _, pf := range personalFolders {
			pfPath := filepath.Join(homeClean, pf)
			if isSameOrSubpath(clean, pfPath) {
				return fmt.Errorf("%w: personal folder (%s) cannot be used as vault storage", ErrForbiddenDirectory, pf)
			}
		}

		// Also check OneDrive inside user profile if named "OneDrive - ..."
		relToHome, relErr := filepath.Rel(strings.ToLower(homeClean), strings.ToLower(clean))
		if relErr == nil && !strings.HasPrefix(relToHome, "..") {
			firstSeg := strings.Split(relToHome, string(filepath.Separator))[0]
			if strings.HasPrefix(firstSeg, "onedrive") {
				return fmt.Errorf("%w: OneDrive folder cannot be used as vault storage", ErrForbiddenDirectory)
			}
		}

		// Protect AppData except dedicated subdirectories inside os.TempDir() for automated testing
		appDataRoot := filepath.Join(homeClean, "AppData")
		if isSameOrSubpath(clean, appDataRoot) {
			tempDir := filepath.Clean(os.TempDir())
			if canonTemp, err := filepath.EvalSymlinks(tempDir); err == nil {
				tempDir = filepath.Clean(canonTemp)
			}
			// Allow subdirectories strictly inside os.TempDir() (used by t.TempDir()), but not Temp root itself
			if strings.EqualFold(clean, tempDir) || !isStrictSubpath(clean, tempDir) {
				return fmt.Errorf("%w: AppData system directory is not allowed", ErrForbiddenDirectory)
			}
		}
	}

	if oneDriveEnv := os.Getenv("OneDrive"); oneDriveEnv != "" {
		if isSameOrSubpath(clean, filepath.Clean(oneDriveEnv)) {
			return fmt.Errorf("%w: OneDrive directory is not allowed", ErrForbiddenDirectory)
		}
	}

	for _, extra := range extraForbidden {
		if extra == "" {
			continue
		}
		if extraAbs, err := filepath.Abs(extra); err == nil {
			if isSameOrSubpath(clean, filepath.Clean(extraAbs)) {
				return fmt.Errorf("%w: application directory (%s) is not allowed", ErrForbiddenDirectory, extraAbs)
			}
		}
	}

	return nil
}

// NewVault initializes a Vault on a validated dedicated directory and cleans any orphaned staging files.
func NewVault(dirPath string, extraForbidden ...string) (*Vault, error) {
	canonicalRoot, err := ValidateDedicatedDirectory(dirPath, extraForbidden...)
	if err != nil {
		return nil, err
	}

	v := &Vault{
		rootDir:       canonicalRoot,
		canonicalRoot: canonicalRoot,
	}

	if err := v.PurgeStaging(); err != nil {
		return nil, err
	}
	return v, nil
}

// RootDir returns the canonical dedicated storage directory path.
func (v *Vault) RootDir() string {
	return v.canonicalRoot
}

// SetMaxVaultBytes configures an optional total vault storage quota (used for automated full-disk tests).
func (v *Vault) SetMaxVaultBytes(maxBytes int64) {
	v.mu.Lock()
	v.maxVaultBytes = maxBytes
	v.mu.Unlock()
}

// PurgeStaging removes any leftover .part files inside .homevault_staging.
func (v *Vault) PurgeStaging() error {
	stagingPath := filepath.Join(v.canonicalRoot, StagingDirName)
	if err := os.RemoveAll(stagingPath); err != nil {
		return fmt.Errorf("purge staging directory: %w", err)
	}
	if err := os.MkdirAll(stagingPath, 0700); err != nil {
		return fmt.Errorf("initialize staging directory: %w", err)
	}
	return nil
}

// ValidateFileName verifies that a single file or folder name (not a path) is safe on Windows.
func ValidateFileName(name string) error {
	if name == "" || name == "." || name == ".." {
		return fmt.Errorf("%w: name cannot be empty or dot-relative", ErrInvalidFileName)
	}
	if len(name) > 200 {
		return fmt.Errorf("%w: name exceeds 200 characters", ErrInvalidFileName)
	}
	if strings.EqualFold(name, StagingDirName) {
		return fmt.Errorf("%w: reserved internal name", ErrInvalidFileName)
	}
	// Trailing dots or spaces are stripped by Windows Win32 APIs and cause spoofing bugs
	if strings.HasSuffix(name, ".") || strings.HasSuffix(name, " ") || strings.HasPrefix(name, " ") {
		return fmt.Errorf("%w: name cannot start with a space or end with a space or period", ErrInvalidFileName)
	}

	illegalChars := `<>:"/\|?*`
	for _, r := range name {
		if r < 32 || strings.ContainsRune(illegalChars, r) {
			return fmt.Errorf("%w: name contains illegal character", ErrInvalidFileName)
		}
	}

	// Check Windows reserved device names (with or without extensions, e.g. CON or CON.txt)
	base := name
	if dotIdx := strings.IndexByte(name, '.'); dotIdx != -1 {
		base = name[:dotIdx]
	}
	if windowsReservedNames[strings.ToUpper(strings.TrimSpace(base))] {
		return fmt.Errorf("%w: '%s' is a reserved Windows device name", ErrInvalidFileName, name)
	}

	return nil
}

// ResolveSafePath resolves a relative slash/backslash path strictly inside the canonical vault root.
// It rejects any traversal (".."), staging directory access, or symlink/junction escape.
func (v *Vault) ResolveSafePath(relPath string, allowRoot bool) (string, string, error) {
	normalized := strings.ReplaceAll(strings.TrimSpace(relPath), `\`, `/`)
	normalized = strings.TrimPrefix(normalized, "/")
	normalized = strings.TrimSuffix(normalized, "/")

	if normalized == "" || normalized == "." {
		if !allowRoot {
			return "", "", fmt.Errorf("%w: path is required", ErrInvalidFileName)
		}
		return v.canonicalRoot, "", nil
	}

	if filepath.VolumeName(relPath) != "" || strings.HasPrefix(relPath, `\\`) || strings.HasPrefix(relPath, "/") || strings.HasPrefix(relPath, `\`) {
		// Allow single leading slash only if all segments are clean relative segments, wait:
		// raw "../" or leading "\\"UNC or C:\ must be rejected. Let's reject leading "\\" or volume names outright.
		if filepath.VolumeName(relPath) != "" || strings.HasPrefix(relPath, `\\`) {
			return "", "", ErrPathTraversal
		}
	}

	segments := strings.Split(normalized, "/")
	cleanSegments := make([]string, 0, len(segments))
	for _, seg := range segments {
		if seg == "" || seg == "." {
			continue
		}
		if seg == ".." {
			return "", "", ErrPathTraversal
		}
		if strings.EqualFold(seg, StagingDirName) {
			return "", "", ErrPathTraversal
		}
		if err := ValidateFileName(seg); err != nil {
			return "", "", err
		}
		cleanSegments = append(cleanSegments, seg)
	}

	if len(cleanSegments) == 0 {
		if !allowRoot {
			return "", "", ErrInvalidFileName
		}
		return v.canonicalRoot, "", nil
	}

	joined := filepath.Join(append([]string{v.canonicalRoot}, cleanSegments...)...)
	cleanTarget := filepath.Clean(joined)

	if !isStrictSubpath(cleanTarget, v.canonicalRoot) {
		return "", "", ErrPathTraversal
	}

	// Verify every existing component along the path is not a symlink/reparse point escaping the vault
	current := v.canonicalRoot
	for _, seg := range cleanSegments {
		current = filepath.Join(current, seg)
		fi, err := os.Lstat(current)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				break
			}
			return "", "", err
		}
		// Reject symlinks or NTFS junctions/reparse points (ModeSymlink, ModeIrregular, or FILE_ATTRIBUTE_REPARSE_POINT)
		if isReparseOrLink(fi) {
			return "", "", fmt.Errorf("%w: symbolic links and NTFS junctions are not permitted inside the vault", ErrPathTraversal)
		}
		resolved, err := filepath.EvalSymlinks(current)
		if err != nil {
			return "", "", ErrPathTraversal
		}
		if !isStrictSubpath(filepath.Clean(resolved), v.canonicalRoot) {
			return "", "", ErrPathTraversal
		}
	}

	return cleanTarget, strings.Join(cleanSegments, "/"), nil
}

// CreateSubfolder creates a new folder inside the vault, rejecting duplicates.
func (v *Vault) CreateSubfolder(parentRelDir string, folderName string) (string, error) {
	if err := ValidateFileName(folderName); err != nil {
		return "", err
	}

	combinedRel := folderName
	if strings.TrimSpace(parentRelDir) != "" {
		combinedRel = strings.TrimSuffix(strings.ReplaceAll(parentRelDir, `\`, `/`), "/") + "/" + folderName
	}

	absTarget, cleanRel, err := v.ResolveSafePath(combinedRel, false)
	if err != nil {
		return "", err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if _, err := os.Lstat(absTarget); err == nil {
		return "", ErrDuplicateFile
	}

	parentDir := filepath.Dir(absTarget)
	if _, err := os.Stat(parentDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("%w: parent directory does not exist", ErrFileNotFound)
		}
		return "", err
	}

	if err := os.Mkdir(absTarget, 0700); err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", ErrDuplicateFile
		}
		return "", fmt.Errorf("create folder: %w", err)
	}
	return cleanRel, nil
}

// SaveUpload streams an uploaded file in bounded 64 KiB chunks into a staging .part file,
// verifies size/quota limits and non-existence of the target filename, and atomically moves it into place.
// If interrupted or rejected, the staging .part file is deleted automatically.
func (v *Vault) SaveUpload(ctx context.Context, relDir string, fileName string, src io.Reader, maxUploadBytes int64) (*EntryInfo, string, error) {
	if err := ValidateFileName(fileName); err != nil {
		return nil, "", err
	}

	absDir, cleanDirRel, err := v.ResolveSafePath(relDir, true)
	if err != nil {
		return nil, "", err
	}

	dirInfo, err := os.Stat(absDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", ErrFileNotFound
		}
		return nil, "", err
	}
	if !dirInfo.IsDir() {
		return nil, "", fmt.Errorf("%w: destination is not a directory", ErrInvalidFileName)
	}

	destPath := filepath.Join(absDir, fileName)
	destRel := fileName
	if cleanDirRel != "" {
		destRel = cleanDirRel + "/" + fileName
	}

	// Fast pre-check for duplicate file before streaming bytes
	v.mu.Lock()
	if _, err := os.Lstat(destPath); err == nil {
		v.mu.Unlock()
		return nil, "", ErrDuplicateFile
	}
	maxVault := v.maxVaultBytes
	v.mu.Unlock()

	var currentVaultBytes int64
	if maxVault > 0 {
		stats, err := v.computeStats()
		if err == nil {
			currentVaultBytes = stats.TotalBytes
		}
	}

	// Create unique temporary .part file inside .homevault_staging
	stagingDir := filepath.Join(v.canonicalRoot, StagingDirName)
	if err := os.MkdirAll(stagingDir, 0700); err != nil {
		return nil, "", fmt.Errorf("prepare staging directory: %w", err)
	}

	randBytes := make([]byte, 12)
	_, _ = rand.Read(randBytes)
	partPath := filepath.Join(stagingDir, fmt.Sprintf("upload-%s.part", hex.EncodeToString(randBytes)))

	partFile, err := os.OpenFile(partPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return nil, "", fmt.Errorf("create staging file: %w", err)
	}

	committed := false
	defer func() {
		_ = partFile.Close()
		if !committed {
			_ = os.Remove(partPath)
		}
	}()

	buf := make([]byte, StreamBufferSize)
	hasher := sha256.New()
	var written int64

	for {
		if err := ctx.Err(); err != nil {
			return nil, "", fmt.Errorf("%w: %v", ErrUploadInterrupted, err)
		}

		n, readErr := src.Read(buf)
		if n > 0 {
			written += int64(n)
			if maxUploadBytes > 0 && written > maxUploadBytes {
				return nil, "", ErrFileTooLarge
			}
			if maxVault > 0 && (currentVaultBytes+written) > maxVault {
				return nil, "", ErrDiskFull
			}

			chunk := buf[:n]
			if _, wErr := partFile.Write(chunk); wErr != nil {
				return nil, "", fmt.Errorf("%w: %v", ErrDiskFull, wErr)
			}
			_, _ = hasher.Write(chunk)
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			if errors.Is(readErr, io.ErrUnexpectedEOF) || errors.Is(readErr, context.Canceled) {
				return nil, "", fmt.Errorf("%w: %v", ErrUploadInterrupted, readErr)
			}
			if strings.Contains(strings.ToLower(readErr.Error()), "http: request body too large") {
				return nil, "", ErrFileTooLarge
			}
			return nil, "", fmt.Errorf("%w: %v", ErrUploadInterrupted, readErr)
		}
	}

	if err := partFile.Sync(); err != nil {
		return nil, "", fmt.Errorf("flush staging file: %w", err)
	}
	if err := partFile.Close(); err != nil {
		return nil, "", fmt.Errorf("close staging file: %w", err)
	}

	// Atomically claim the destination filename without overwriting existing files
	v.mu.Lock()
	defer v.mu.Unlock()

	if _, err := os.Lstat(destPath); err == nil {
		return nil, "", ErrDuplicateFile
	}

	// Reserve destination using O_CREATE|O_EXCL or os.Link/Rename under mutex
	if err := os.Rename(partPath, destPath); err != nil {
		return nil, "", fmt.Errorf("finalize uploaded file: %w", err)
	}
	committed = true

	fi, err := os.Stat(destPath)
	if err != nil {
		return nil, "", err
	}

	shaHex := hex.EncodeToString(hasher.Sum(nil))
	ext := strings.ToLower(strings.TrimPrefix(filepath.Ext(fileName), "."))

	return &EntryInfo{
		Name:      fileName,
		RelPath:   destRel,
		IsDir:     false,
		Size:      fi.Size(),
		ModTime:   fi.ModTime().UTC().Format(time.RFC3339),
		Extension: ext,
	}, shaHex, nil
}

// ListDirectory lists the files and subfolders in relDir and computes storage statistics.
func (v *Vault) ListDirectory(relDir string) (*ListingResult, error) {
	absDir, cleanRel, err := v.ResolveSafePath(relDir, true)
	if err != nil {
		return nil, err
	}

	dirEntries, err := os.ReadDir(absDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, ErrFileNotFound
		}
		return nil, err
	}

	entries := make([]EntryInfo, 0, len(dirEntries))
	for _, de := range dirEntries {
		name := de.Name()
		if strings.EqualFold(name, StagingDirName) {
			continue
		}
		// Skip any symlinks/junctions so they cannot be browsed or downloaded
		if de.Type()&os.ModeSymlink != 0 {
			continue
		}
		fullEntryPath := filepath.Join(absDir, name)
		resolved, err := filepath.EvalSymlinks(fullEntryPath)
		if err != nil || !isStrictSubpath(filepath.Clean(resolved), v.canonicalRoot) {
			continue
		}

		fi, err := de.Info()
		if err != nil {
			continue
		}

		entryRel := name
		if cleanRel != "" {
			entryRel = cleanRel + "/" + name
		}

		var ext string
		var size int64
		if !fi.IsDir() {
			size = fi.Size()
			ext = strings.ToLower(strings.TrimPrefix(filepath.Ext(name), "."))
		}

		entries = append(entries, EntryInfo{
			Name:      name,
			RelPath:   entryRel,
			IsDir:     fi.IsDir(),
			Size:      size,
			ModTime:   fi.ModTime().UTC().Format(time.RFC3339),
			Extension: ext,
		})
	}

	// Sort folders first, then alphabetically case-insensitively
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})

	stats, err := v.computeStats()
	if err != nil {
		return nil, err
	}

	return &ListingResult{
		CurrentDir: cleanRel,
		Entries:    entries,
		Stats:      stats,
	}, nil
}

// OpenDownload opens a file inside the vault for streaming download.
func (v *Vault) OpenDownload(relFilePath string) (*os.File, *EntryInfo, error) {
	absFile, cleanRel, err := v.ResolveSafePath(relFilePath, false)
	if err != nil {
		return nil, nil, err
	}

	fi, err := os.Lstat(absFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, ErrFileNotFound
		}
		return nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, ErrPathTraversal
	}
	if fi.IsDir() {
		return nil, nil, fmt.Errorf("%w: cannot download a folder directly", ErrInvalidFileName)
	}

	f, err := os.Open(absFile)
	if err != nil {
		return nil, nil, err
	}

	info := &EntryInfo{
		Name:      fi.Name(),
		RelPath:   cleanRel,
		IsDir:     false,
		Size:      fi.Size(),
		ModTime:   fi.ModTime().UTC().Format(time.RFC3339),
		Extension: strings.ToLower(strings.TrimPrefix(filepath.Ext(fi.Name()), ".")),
	}
	return f, info, nil
}

func (v *Vault) computeStats() (VaultStats, error) {
	stats := VaultStats{
		ByCategory: map[string]int64{
			"documents": 0,
			"images":    0,
			"media":     0,
			"archives":  0,
			"other":     0,
		},
	}

	err := filepath.WalkDir(v.canonicalRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if strings.EqualFold(path, v.canonicalRoot) {
			return nil
		}
		if strings.EqualFold(d.Name(), StagingDirName) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}

		if d.IsDir() {
			stats.TotalDirs++
			return nil
		}

		fi, infoErr := d.Info()
		if infoErr != nil {
			return nil
		}

		size := fi.Size()
		stats.TotalFiles++
		stats.TotalBytes += size
		cat := categorizeExtension(filepath.Ext(d.Name()))
		stats.ByCategory[cat] += size
		return nil
	})
	return stats, err
}

func categorizeExtension(ext string) string {
	switch strings.ToLower(strings.TrimPrefix(ext, ".")) {
	case "pdf", "doc", "docx", "txt", "md", "rtf", "xls", "xlsx", "csv", "ppt", "pptx":
		return "documents"
	case "jpg", "jpeg", "png", "gif", "webp", "bmp", "svg", "ico", "tiff":
		return "images"
	case "mp4", "mkv", "mov", "avi", "webm", "mp3", "wav", "flac", "ogg", "m4a":
		return "media"
	case "zip", "tar", "gz", "7z", "rar", "bz2":
		return "archives"
	default:
		return "other"
	}
}

func evalDeepestExisting(path string) (string, error) {
	cur := filepath.Clean(path)
	var missingTail []string

	for {
		resolved, err := filepath.EvalSymlinks(cur)
		if err == nil {
			for i := len(missingTail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, missingTail[i])
			}
			return filepath.Clean(resolved), nil
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return filepath.Clean(path), nil
		}
		missingTail = append(missingTail, filepath.Base(cur))
		cur = parent
	}
}

func isSameOrSubpath(candidate, targetRoot string) bool {
	c := strings.ToLower(filepath.Clean(candidate))
	r := strings.ToLower(filepath.Clean(targetRoot))
	if c == r {
		return true
	}
	if !strings.HasSuffix(r, string(filepath.Separator)) {
		r += string(filepath.Separator)
	}
	return strings.HasPrefix(c, r)
}

func isStrictSubpath(candidate, targetRoot string) bool {
	c := strings.ToLower(filepath.Clean(candidate))
	r := strings.ToLower(filepath.Clean(targetRoot))
	if c == r {
		return false
	}
	if !strings.HasSuffix(r, string(filepath.Separator)) {
		r += string(filepath.Separator)
	}
	return strings.HasPrefix(c, r)
}

func isReparseOrLink(fi os.FileInfo) bool {
	if fi == nil {
		return false
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return true
	}
	if sys, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && sys != nil {
		if sys.FileAttributes&syscall.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return true
		}
	}
	return false
}
