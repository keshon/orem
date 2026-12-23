package controller

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/keshon/orem/apps/internal/stackstate"
)

const backupMagic = "OREM-BACKUP-1\x00"
const backupLimit = 128 << 20
const backupIterations = 600000
const PolicyRecoveryFile = "policy-recovery.json"

// HoldRuntime prevents an offline backup from racing controller policy writes.
func HoldRuntime(root string) (*os.File, error) {
	state := filepath.Join(root, ".state")
	err := os.MkdirAll(state, 0700)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(state)
	if err != nil || !info.IsDir() {
		return nil, errors.New("invalid controller state directory")
	}
	return lockFile(filepath.Join(state, "controller-running.lock"))
}

// Backup encrypts the controller state and matching deployment files with a
// passphrase. The panel must be stopped; traffic nodes continue independently.
func Backup(root, output, passphrase string) error {
	if len(passphrase) < 12 {
		return errors.New("use a backup passphrase of at least 12 characters")
	}
	offline, err := HoldRuntime(root)
	if err != nil {
		return errors.New("stop the controller panel before taking a backup")
	}
	defer offline.Close()
	t, err := begin(root)
	if err != nil {
		return err
	}
	defer t.lock.Close()
	var archive bytes.Buffer
	zipped := gzip.NewWriter(&archive)
	tape := tar.NewWriter(zipped)
	var total int64
	for _, name := range backupRoots {
		path := filepath.Join(root, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		err = filepath.WalkDir(path, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			relative, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			if excludedBackupPath(filepath.ToSlash(relative)) {
				if entry.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			if info.Mode()&os.ModeSocket != 0 {
				return nil
			}
			if !info.Mode().IsRegular() && !info.IsDir() {
				return fmt.Errorf("unsupported backup file: %s", relative)
			}
			total += info.Size()
			if total > backupLimit {
				return errors.New("controller backup exceeds 128 MiB; move large operator assets outside the stack")
			}
			header, err := tar.FileInfoHeader(info, "")
			if err != nil {
				return err
			}
			header.Name = filepath.ToSlash(relative)
			err = tape.WriteHeader(header)
			if err != nil || info.IsDir() {
				return err
			}
			file, err := os.Open(path)
			if err != nil {
				return err
			}
			_, err = io.CopyN(tape, file, info.Size())
			return errors.Join(err, file.Close())
		})
		if err != nil {
			return err
		}
	}
	err = errors.Join(tape.Close(), zipped.Close())
	if err != nil {
		return err
	}
	salt := make([]byte, 32)
	if _, err = rand.Read(salt); err != nil {
		return err
	}
	aead, err := backupCipher(passphrase, salt)
	if err != nil {
		return err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return err
	}
	header := append(append([]byte(backupMagic), salt...), nonce...)
	sealed := aead.Seal(nil, nonce, archive.Bytes(), header)
	file, err := os.OpenFile(output, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(header)
	if err == nil {
		_, err = file.Write(sealed)
	}
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		_ = os.Remove(output)
	}
	return err
}

var backupRoots = []string{
	".env", ".env.alerts", ".env.node", ".state", "data", "routes.conf", "compose.override.yaml",
	"ctl", "compose.yaml", "Dockerfile", "README.md", "LICENSE", ".env.example", ".env.alerts.example", ".gitignore", ".gitattributes", ".dockerignore",
	"apps", "caddy", "scripts", "lib", "deploy", "traefik", "docs", "assets", "tests", ".github", ".agents",
}

func excludedBackupPath(path string) bool {
	return path == ".state/ctl-bin" || path == ".state/lock" || path == ".state/controller.lock" || path == ".state/controller-running.lock" || path == "data/caddy/relay-artifacts" || strings.Contains("/"+path+"/", "/__pycache__/")
}

func backupCipher(passphrase string, salt []byte) (cipher.AEAD, error) {
	key, err := pbkdf2.Key(sha256.New, passphrase, salt, backupIterations, 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// Restore extracts an authenticated backup into a new directory. No existing
// controller files are overwritten, even if the backup is incomplete or invalid.
func Restore(input, destination, passphrase string) error {
	if _, err := os.Lstat(destination); !errors.Is(err, os.ErrNotExist) {
		return errors.New("restore destination must not exist")
	}
	file, err := os.Open(input)
	if err != nil {
		return err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, backupLimit+(1<<20)))
	if err != nil || len(raw) < len(backupMagic)+32+12+16 || !bytes.HasPrefix(raw, []byte(backupMagic)) {
		return errors.New("invalid controller backup")
	}
	salt := raw[len(backupMagic) : len(backupMagic)+32]
	aead, err := backupCipher(passphrase, salt)
	if err != nil {
		return err
	}
	end := len(backupMagic) + 32 + aead.NonceSize()
	plain, err := aead.Open(nil, raw[end-aead.NonceSize():end], raw[end:], raw[:end])
	if err != nil {
		return errors.New("backup authentication failed")
	}
	work, err := os.MkdirTemp(filepath.Dir(destination), ".orem-restore-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)
	zipped, err := gzip.NewReader(bytes.NewReader(plain))
	if err != nil {
		return err
	}
	defer zipped.Close()
	tape := tar.NewReader(zipped)
	var total int64
	for {
		header, err := tape.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		name := filepath.FromSlash(header.Name)
		if !filepath.IsLocal(name) || filepath.Clean(name) != name || excludedBackupPath(header.Name) {
			return errors.New("unsafe backup path")
		}
		path := filepath.Join(work, name)
		if header.Typeflag == tar.TypeDir {
			if err = os.MkdirAll(path, 0700); err != nil {
				return err
			}
			continue
		}
		if header.Typeflag != tar.TypeReg || header.Size < 0 || header.Size > backupLimit-total {
			return errors.New("invalid backup file or size")
		}
		total += header.Size
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return err
		}
		mode := os.FileMode(0600)
		if header.Mode&0100 != 0 {
			mode = 0700
		}
		output, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
		if err != nil {
			return err
		}
		_, err = io.CopyN(output, tape, header.Size)
		err = errors.Join(err, output.Close())
		if err != nil {
			return err
		}
	}
	if _, err = stackstate.Read(work); err != nil {
		return fmt.Errorf("invalid restored controller state: %w", err)
	}
	err = authorizePolicyRecovery(work)
	if err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		if err = os.Chmod(work, 0700); err != nil {
			return err
		}
	}
	return os.Rename(work, destination)
}

func authorizePolicyRecovery(root string) error {
	dir := filepath.Join(root, ".state", "exit-policy")
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	registered := make(map[string]bool)
	valid := regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".registration")
		if ok && valid.MatchString(id) {
			registered[id] = true
		}
	}
	if len(registered) == 0 {
		return nil
	}
	raw, err := json.Marshal(registered)
	if err != nil {
		return err
	}
	// Restore happens in a private, unpublished staging directory.
	return os.WriteFile(filepath.Join(dir, PolicyRecoveryFile), raw, 0600)
}
