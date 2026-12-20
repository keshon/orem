package controller

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/stackstate"
)

var operationID = regexp.MustCompile(`^[a-f0-9-]{36}$`)

// Receipt is stored before acknowledging an asynchronous account operation.
// Expected is a digest of the candidate registry, never the credential itself.
type Receipt struct {
	ID          string    `json:"id"`
	Fingerprint string    `json:"fingerprint"`
	Expected    string    `json:"expected,omitempty"`
	Done        bool      `json:"done"`
	Error       string    `json:"error,omitempty"`
	Finished    time.Time `json:"finished,omitempty"`
}

func registryDigest(raw string) string {
	digest := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(digest[:])
}

func fingerprint(args []string) string {
	// Strings have an unambiguous JSON representation, including empty values.
	raw, _ := json.Marshal(args)
	return registryDigest(string(raw))
}

func (receipt Receipt) Matches(args []string) bool { return receipt.Fingerprint == fingerprint(args) }

func ReadReceipt(root, id string) (Receipt, error) {
	var receipt Receipt
	if !operationID.MatchString(id) {
		return receipt, errors.New("Invalid operation ID")
	}
	raw, err := os.ReadFile(filepath.Join(root, ".state", "operations", id+".json"))
	if err != nil {
		return receipt, err
	}
	err = json.Unmarshal(raw, &receipt)
	if err != nil || receipt.ID != id || len(receipt.Fingerprint) != 64 {
		return Receipt{}, errors.New("invalid operation receipt")
	}
	return receipt, nil
}

func (t *transaction) saveReceipt(receipt Receipt) error {
	dir := filepath.Join(t.state, "operations")
	info, err := os.Lstat(dir)
	if err == nil && !info.IsDir() {
		return errors.New("operation receipt directory is not a directory")
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	raw, err := json.Marshal(receipt)
	if err != nil {
		return err
	}
	return writeState(filepath.Join(dir, receipt.ID+".json"), string(raw), filepath.Join(t.state, "users"))
}

// ReserveOperation makes retries with the same ID safe across panel restarts.
type ReservedOperation struct {
	transaction *transaction
	receipt     Receipt
	args        []string
}

func ReserveOperation(root, id string, args []string) (*ReservedOperation, error) {
	if !operationID.MatchString(id) || len(args) < 2 {
		return nil, errors.New("Invalid operation ID or arguments")
	}
	t, err := begin(root)
	if err != nil {
		return nil, err
	}
	receipt, err := ReadReceipt(root, id)
	if err == nil {
		t.lock.Close()
		if receipt.Fingerprint != fingerprint(args) {
			return nil, errors.New("Operation ID already belongs to a different change")
		}
		return nil, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		t.lock.Close()
		return nil, err
	}
	receipt = Receipt{ID: id, Fingerprint: fingerprint(args)}
	err = t.saveReceipt(receipt)
	if err != nil {
		t.lock.Close()
		return nil, err
	}
	return &ReservedOperation{transaction: t, receipt: receipt, args: append([]string(nil), args...)}, nil
}

// Run finishes a reservation while retaining the same publication lock.
func (operation *ReservedOperation) Run() error {
	t := operation.transaction
	defer t.lock.Close()
	receipt := operation.receipt
	args := operation.args
	_, err := t.user(args[0], args[1], args[2:], &receipt)
	receipt.Done, receipt.Finished = true, time.Now().UTC()
	if err != nil {
		receipt.Error = err.Error()
	}
	return errors.Join(err, t.saveReceipt(receipt))
}

func RecoverOperations(root string) error {
	t, err := begin(root)
	if err != nil {
		return err
	}
	return t.lock.Close()
}

func (t *transaction) recoverOperations() error {
	entries, err := os.ReadDir(filepath.Join(t.state, "operations"))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	current := registryDigest(stackstate.Registry(t.current.Accounts))
	for _, entry := range entries {
		id, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok || !operationID.MatchString(id) {
			continue
		}
		receipt, err := ReadReceipt(t.root, id)
		if err != nil {
			return err
		}
		if receipt.Done {
			continue
		}
		receipt.Done, receipt.Finished = true, time.Now().UTC()
		if receipt.Expected == "" || receipt.Expected != current {
			receipt.Error = "The previous controller process stopped before confirming this change. Review the current user state before retrying."
		}
		if err = t.saveReceipt(receipt); err != nil {
			return err
		}
	}
	return nil
}
