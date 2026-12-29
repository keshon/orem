package fleet

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func RecordPath(dir, id string) string {
	return filepath.Join(dir, id+".registration")
}

func Load(dir, id string) (Record, error) {
	var record Record
	data, err := os.ReadFile(RecordPath(dir, id))
	if err != nil {
		return record, err
	}
	err = json.Unmarshal(data, &record)
	return record, err
}

// Save replaces one registration under the caller's policy lock.
func Save(dir, id string, record Record) error {
	data, err := json.Marshal(record)
	if err != nil {
		return err
	}
	return nodepolicy.WritePrivate(RecordPath(dir, id), data)
}
