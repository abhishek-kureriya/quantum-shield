// Package inventory persists findings in a JSON file and exports them.
package inventory

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/model"
)

const DefaultPath = ".quantumshield/inventory.json"

func Load(path string) ([]model.Finding, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var items []model.Finding
	return items, json.Unmarshal(data, &items)
}

// Add merges findings into the inventory; a re-scan replaces the older entry.
// It returns the new inventory size.
func Add(path string, findings []model.Finding) (int, error) {
	items, err := Load(path)
	if err != nil {
		return 0, err
	}
	idx := map[string]int{}
	for i, f := range items {
		idx[f.Key()] = i
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for _, f := range findings {
		f.ScannedAt = now
		if i, ok := idx[f.Key()]; ok {
			items[i] = f
			continue
		}
		idx[f.Key()] = len(items)
		items = append(items, f)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return 0, err
	}
	data, _ := json.MarshalIndent(items, "", "  ")
	return len(items), os.WriteFile(path, data, 0o644)
}

func Export(w io.Writer, items []model.Finding, format string) error {
	switch format {
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		return enc.Encode(items)
	case "csv":
		cw := csv.NewWriter(w)
		cw.Write([]string{"source", "location", "category", "algorithm", "risk", "detail", "recommendation", "scanned_at"})
		for _, f := range items {
			cw.Write([]string{f.Source, f.Location, f.Category, f.Algorithm, string(f.Risk), f.Detail, f.Recommendation, f.ScannedAt})
		}
		cw.Flush()
		return cw.Error()
	}
	return errors.New("unsupported format: " + format)
}
