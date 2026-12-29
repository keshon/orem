package fleet

import (
	"encoding/json"
	"os"
	"path/filepath"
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
