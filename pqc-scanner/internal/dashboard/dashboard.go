// Package dashboard serves a local web UI over the inventory.
package dashboard

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"

	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/inventory"
	"github.com/abhishek-kureriya/quantum-shield/pqc-scanner/internal/report"
)

//go:embed web
var web embed.FS

// Handler serves the UI and a read-only JSON API; the inventory is re-read on
// every request so new scans appear without restarting.
func Handler(invPath string) http.Handler {
	mux := http.NewServeMux()
	sub, _ := fs.Sub(web, "web")
	mux.Handle("/", http.FileServer(http.FS(sub)))
	mux.HandleFunc("/api/report", func(w http.ResponseWriter, r *http.Request) {
		items, err := inventory.Load(invPath)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(report.Build(items))
	})
	return mux
}
