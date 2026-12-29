package panel

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/keshon/orem/apps/internal/controller"
	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/nodepolicy"
	"github.com/keshon/orem/apps/internal/registration"
	"github.com/keshon/orem/apps/internal/stackstate"
	"github.com/keshon/orem/apps/internal/wireguard"
)

func (p *panel) registerNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	var input struct {
		Address     netip.Addr `json:"address"`
		LinkPort    uint16     `json:"linkPort"`
		FirstPort   uint16     `json:"firstPort"`
		LastPort    uint16     `json:"lastPort"`
		GatewayPort uint16     `json:"gatewayPort"`
		StateDir    string     `json:"stateDir"`
		ExitHost    string     `json:"exitHost"`
		TLSDir      string     `json:"tlsDir"`
		Ingress     string     `json:"ingress"`
		WebUpstream string     `json:"webUpstream"`
		LegacyRoot  string     `json:"legacyRoot"`
		GatewayName string     `json:"gatewayName"`
		Users       []string   `json:"users"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	fieldError := func(field, message string) {
		w.Header().Set("X-OREM-Field", field)
		http.Error(w, message, http.StatusBadRequest)
	}
	switch {
	case err != nil || decoder.Decode(new(any)) != io.EOF || p.enrollment == nil || p.policies.publicHost == "":
		http.Error(w, "Invalid node registration request or enrollment is unavailable.", http.StatusBadRequest)
		return
	case !registration.ValidID(id):
		fieldError("id", "Use a lowercase letter followed by lowercase letters, digits or hyphens. Local and direct are reserved.")
		return
	case !input.Address.Is4() || input.Address.IsUnspecified() || input.Address.IsMulticast() || wireguard.Pool.Contains(input.Address):
		fieldError("address", "Enter an IPv4 address outside OREM's private link range.")
		return
	case !wireguard.ValidPort(input.LinkPort):
		fieldError("link-port", "Use UDP 443 or a port from 1024 to 65535.")
		return
	case input.ExitHost != "" && !stackstate.ValidExitHost(input.ExitHost):
		fieldError("exit-host", "Enter a valid DNS hostname for this exit.")
		return
	case input.GatewayPort != 0 && len(input.Users) == 0:
		fieldError("exit-users", "Select at least one user.")
		return
	}
	// Validate all installer settings before issuing the one-time registration response.
	reg := registration.Config{ID: id, PolicyURL: "https://" + p.policies.publicHost + "/exit-policy/" + id, Token: strings.Repeat("a", 64), PublicKey: strings.Repeat("b", 64), FirstPort: input.FirstPort, LastPort: input.LastPort, GatewayPort: input.GatewayPort, StateDir: input.StateDir, ExitHost: input.ExitHost, TLSDir: input.TLSDir, Ingress: input.Ingress, WebUpstream: input.WebUpstream, LegacyRoot: input.LegacyRoot, GatewayName: input.GatewayName}
	if input.LegacyRoot != "" {
		if input.ExitHost == p.policies.publicHost {
			_, port, err := net.SplitHostPort(p.enrollment.Gateway)
			if err != nil || port != strconv.Itoa(int(input.GatewayPort)) || p.enrollment.GatewayName == "" {
				http.Error(w, "Master migration must retain the existing relay gateway port and certificate name.", http.StatusConflict)
				return
			}
			input.GatewayName = p.enrollment.GatewayName
		} else if input.GatewayName != input.ExitHost {
			http.Error(w, "Remote exit migration must retain the existing gateway certificate name.", http.StatusConflict)
			return
		}
		reg.GatewayName = input.GatewayName
		reg.PublicGateway = input.Address
	}
	if err = reg.ValidateWebUpstream(); err != nil {
		fieldError("web-upstream", err.Error())
		return
	}
	if err = reg.Validate(); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if input.GatewayPort == 0 && len(input.Users) != 0 {
		fieldError("exit-users", "Only exits can grant user access.")
		return
	}
	p.policies.mu.Lock()
	defer p.policies.mu.Unlock()
	record := fleet.Record{Node: &fleet.Node{Address: input.Address, LinkPort: input.LinkPort, GatewayPort: input.GatewayPort, ExitHost: input.ExitHost, ExitStateDir: input.StateDir, ExitTLSDir: input.TLSDir, Ingress: input.Ingress, WebUpstream: input.WebUpstream, LegacyRoot: input.LegacyRoot, GatewayName: input.GatewayName, FirstPort: input.FirstPort, LastPort: input.LastPort}}
	if input.FirstPort != 0 {
		record.Relay = &nodepolicy.RelayConfig{Route: id, Address: input.Address.String()}
	}
	if input.GatewayPort != 0 {
		if input.ExitHost != "" {
			statuses, err := p.policies.statusesLocked()
			if err != nil {
				http.Error(w, "Node registry unavailable.", http.StatusServiceUnavailable)
				return
			}
			for _, status := range statuses {
				if status.ID != id && status.ExitHost == input.ExitHost {
					w.Header().Set("X-OREM-Field", "exit-host")
					http.Error(w, "This exit hostname is already registered.", http.StatusConflict)
					return
				}
			}
		}
		rows, err := os.ReadFile(p.policies.registry)
		if err != nil {
			http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
			return
		}
		record.Logins = usernamesForExit(string(rows), input.Users)
		if len(record.Logins) != len(input.Users) {
			w.Header().Set("X-OREM-Field", "exit-users")
			http.Error(w, "Unknown or duplicate user.", http.StatusBadRequest)
			return
		}
	}
	previous, err := fleet.Load(p.policies.dir, id)
	if err == nil && input.LegacyRoot != "" && (previous.Node == nil || previous.Node.LegacyRoot != "") {
		accounts, readErr := stackstate.LoadAccounts(p.policies.registry)
		if readErr != nil {
			http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
			return
		}
		var current []string
		for _, account := range accounts {
			if slices.Contains(previous.Logins, account.Login) {
				current = append(current, account.Login)
			}
		}
		if !slices.Equal(current, record.Logins) {
			http.Error(w, "Legacy exit migration must retain its registered users.", http.StatusConflict)
			return
		}
		// Keep historical membership IDs even when the account was deleted.
		record.Logins = previous.Logins
	}
	if err == nil && previous.Node == nil && previous.Relay == nil && input.LegacyRoot != "" {
		routes, readErr := controller.ReadExitRoutes(p.policies.registry)
		if readErr != nil || routes[id].Host != input.ExitHost || previous.RelayPort != input.GatewayPort {
			http.Error(w, "Legacy exit migration must retain its hostname and gateway port.", http.StatusConflict)
			return
		}
		address, err := fleet.AllocateAddress(p.policies.dir, input.Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		record.Node.PrivateAddress = address
	} else if err == nil {
		node := previous.Node
		if node == nil || node.PublicKey != "" || node.Address != input.Address || node.LinkPort != input.LinkPort || node.GatewayPort != input.GatewayPort || node.ExitHost != input.ExitHost || node.ExitHost != "" && (node.ExitStateDir != input.StateDir || node.ExitTLSDir != input.TLSDir || node.Ingress != input.Ingress || node.WebUpstream != input.WebUpstream || node.LegacyRoot != input.LegacyRoot || node.GatewayName != input.GatewayName) || node.FirstPort != input.FirstPort || node.LastPort != input.LastPort || !slices.Equal(previous.Logins, record.Logins) {
			w.Header().Set("X-OREM-Field", "id")
			http.Error(w, "This node ID is already registered.", http.StatusConflict)
			return
		}
		record = previous
	} else if errors.Is(err, os.ErrNotExist) {
		address, err := fleet.AllocateAddress(p.policies.dir, input.Address)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		record.Node.PrivateAddress = address
	} else {
		http.Error(w, "Node registry unavailable.", http.StatusServiceUnavailable)
		return
	}

	identity, err := p.policies.newRegistration(id, record)
	if err != nil {
		http.Error(w, "Could not register node.", http.StatusServiceUnavailable)
		return
	}
	reg.Token, reg.PublicKey = identity.Token, identity.PublicKey
	reg.UpgradeRepository = p.policies.releaseRepository
	command, err := fleet.InstallCommand(reg, p.enrollment.Image, p.enrollment.ArchiveURL, p.enrollment.ArchiveHash)
	if err != nil {
		http.Error(w, "Could not prepare installer.", http.StatusInternalServerError)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		ID      string `json:"id"`
		Command string `json:"command"`
	}{id, command})
}

func (p *policyService) enrollNode(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := r.Header.Values("Authorization")
	if !registration.ValidID(id) || len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	var input struct {
		PublicKey string `json:"publicKey"`
		TokenHash string `json:"tokenHash"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
	decoder.DisallowUnknownFields()
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !wireguard.ValidKey(input.PublicKey) || !archiveDigest.MatchString(input.TokenHash) {
		http.Error(w, "Invalid node identity.", http.StatusBadRequest)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := fleet.Load(p.dir, id)
	inviteHash := hashExitToken(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil || record.Node == nil || subtle.ConstantTimeCompare([]byte(record.Node.InvitationHash), []byte(inviteHash)) != 1 {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	if record.Node.PublicKey != "" {
		if record.Node.PublicKey == input.PublicKey && subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(input.TokenHash)) == 1 {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		http.Error(w, "Invitation already redeemed.", http.StatusConflict)
		return
	}
	if !time.Now().Before(record.Node.InvitationExpires) {
		http.Error(w, "Invitation expired.", http.StatusGone)
		return
	}
	record.Node.PublicKey = input.PublicKey
	record.TokenHash = input.TokenHash
	raw, err := json.Marshal(record)
	if err != nil || nodepolicy.WritePrivate(fleet.RecordPath(p.dir, id), raw) != nil {
		http.Error(w, "Could not persist node identity.", http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
