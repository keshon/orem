package panel

import (
	"log"
	"net/http"
	"regexp"
	"sync"

	"github.com/keshon/orem/apps/internal/controller"
)

var operationID = regexp.MustCompile("^[a-f0-9-]{36}$")

type changes struct {
	mu      sync.Mutex
	running string
}

func (p *panel) startOperation(w http.ResponseWriter, r *http.Request, id string, args []string) {
	if !operationID.MatchString(id) {
		http.Error(w, "Invalid operation ID.", http.StatusBadRequest)
		return
	}
	if _, err := r.Cookie(sessionCookie); err != nil {
		http.Error(w, "Sign in to manage users.", http.StatusUnauthorized)
		return
	}
	p.changes.mu.Lock()
	defer p.changes.mu.Unlock()
	if p.changes.running == id {
		receipt, err := controller.ReadReceipt(p.root, id)
		if err != nil || !receipt.Matches(args) {
			http.Error(w, "Operation ID already belongs to a different change.", http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if p.changes.running != "" {
		http.Error(w, "Another user change is running.", http.StatusConflict)
		return
	}
	operation, err := controller.ReserveOperation(p.root, id, args)
	if err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusAccepted)
	if operation == nil {
		return
	}
	p.changes.running = id
	go p.finishOperation(operation)
}

func (p *panel) finishOperation(operation *controller.ReservedOperation) {
	err := operation.Run()
	if err != nil {
		log.Printf("account operation: %v", err)
	}
	p.changes.mu.Lock()
	p.changes.running = ""
	p.changes.mu.Unlock()
}

func (p *panel) operation(w http.ResponseWriter, r *http.Request) {
	if _, err := r.Cookie(sessionCookie); err != nil {
		http.Error(w, "Sign in to manage users.", http.StatusUnauthorized)
		return
	}
	id := r.PathValue("id")
	result, err := controller.ReadReceipt(p.root, id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	p.changes.mu.Lock()
	running := p.changes.running != ""
	p.changes.mu.Unlock()
	if !result.Done && !running {
		if err = controller.RecoverOperations(p.root); err == nil {
			result, err = controller.ReadReceipt(p.root, id)
			if err != nil {
				http.NotFound(w, r)
				return
			}
		}
	}
	writeJSON(w, http.StatusOK, struct {
		Done  bool   `json:"done"`
		Error string `json:"error,omitempty"`
	}{result.Done, result.Error})
}
