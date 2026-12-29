package panel

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	"github.com/keshon/orem/apps/internal/controller/fleet"
	"github.com/keshon/orem/apps/internal/enrollment"
	"github.com/keshon/orem/apps/internal/nodepolicy"
)

func (p *policyService) queueListener(ctx context.Context, node string, port uint16, draft listenerDraft, target relayExit, gateway string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := fleet.Load(p.dir, node)
	if err != nil || p.protocolPortReserved(node, port, draft.ID) || record.Relay == nil || !p.online(node) || !advertisesPort(record.ListenerPorts, port) {
		return errors.New("the selected relay has not enabled this port")
	}
	if pending, listenerExit := record.ListenerAt(port); pending != nil {
		if pending.Route == draft.ID && listenerExit == draft.ExitID && pending.Identity.Gateway == gateway {
			if fleet.ListenerApplied(record, pending) || time.Now().Unix() < pending.Identity.TokenExpires {
				return nil
			}
			token, err := target.invite(ctx, draft.ID)
			if err != nil {
				if enrolled, _ := target.hasPeer(ctx, draft.ID); enrolled {
					return nil
				}
				return errors.New("could not renew the relay invitation")
			}
			pending.Identity.Token = token
			pending.Identity.TokenExpires = time.Now().Add(enrollment.InvitationLifetime).Unix()
			data, err := json.Marshal(record)
			if err != nil {
				return err
			}
			return nodepolicy.WritePrivate(fleet.RecordPath(p.dir, node), data)
		}
		return errors.New("this relay port is already in use")
	}
	if !record.ListenerAvailable(draft.ID) {
		return errors.New("this relay cannot add another listener for this route")
	}
	owner, err := p.listenerOwnerLocked(draft.ID)
	if err != nil {
		return errors.New("could not read prepared relay routes")
	}
	if owner != "" {
		return errors.New("this route ID is already reserved on another relay")
	}
	if record.Relay.Prepare != nil || record.Applied != record.Published {
		return errors.New("wait for the relay to apply its pending configuration")
	}
	token, err := target.invite(ctx, draft.ID)
	if err != nil || !archiveDigest.MatchString(token) {
		return errors.New("the selected exit could not issue a relay invitation")
	}
	var generation [16]byte
	if _, err := rand.Read(generation[:]); err != nil {
		return errors.New("could not create the listener generation")
	}
	record.AddListener(nodepolicy.RelayListenerPlan{
		Route: draft.ID, Port: port,
		Identity: nodepolicy.RelayIdentityPlan{
			ID: hex.EncodeToString(generation[:]), URL: target.enrollmentURL(),
			Token: token, TokenExpires: time.Now().Add(enrollment.InvitationLifetime).Unix(), Gateway: gateway, ServerName: target.gatewayName(),
		},
	}, draft.ExitID)
	data, err := json.Marshal(record)
	if err != nil {
		return errors.New("could not encode the relay listener")
	}
	if err := nodepolicy.WritePrivate(fleet.RecordPath(p.dir, node), data); err != nil {
		return errors.New("could not save the relay listener")
	}
	return nil
}

func (p *policyService) queueTransit(ctx context.Context, node string, port uint16, draft listenerDraft, gateway, bind string) error {
	p.mu.Lock()
	record, err := fleet.Load(p.dir, node)
	if err != nil || p.protocolPortReserved(node, port, draft.ID) || record.Relay == nil || record.Relay.Address == "" || !p.online(node) ||
		!advertisesPort(record.ListenerPorts, port) {
		p.mu.Unlock()
		return errors.New("the transit relay is not ready")
	}
	pending, listenerExit := record.ListenerAt(port)
	if pending != nil {
		if pending.Route != draft.ID || pending.ForwardTo != gateway || pending.Bind != bind || listenerExit != draft.ExitID {
			p.mu.Unlock()
			return errors.New("the transit relay already has a different listener")
		}
	} else {
		if !record.ListenerAvailable(draft.ID) {
			p.mu.Unlock()
			return errors.New("this relay cannot add another listener for this route")
		}
		var generation [16]byte
		if _, err := rand.Read(generation[:]); err != nil {
			p.mu.Unlock()
			return errors.New("could not create the transit generation")
		}
		record.AddListener(nodepolicy.RelayListenerPlan{
			Route: draft.ID, Port: port, ForwardTo: gateway, Bind: bind,
			Identity: nodepolicy.RelayIdentityPlan{ID: hex.EncodeToString(generation[:])},
		}, draft.ExitID)
		data, err := json.Marshal(record)
		if err != nil || nodepolicy.WritePrivate(fleet.RecordPath(p.dir, node), data) != nil {
			p.mu.Unlock()
			return errors.New("could not save the transit listener")
		}
	}
	listener, _ := record.ListenerAt(port)
	generation := listener.Identity.ID
	p.mu.Unlock()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	wait, cancel := context.WithTimeout(ctx, 32*time.Second)
	defer cancel()
	for {
		select {
		case <-wait.Done():
			return errors.New("the transit relay has not acknowledged its port")
		case <-ticker.C:
			p.mu.Lock()
			record, err := fleet.Load(p.dir, node)
			ready := false
			if err == nil && p.online(node) && record.Relay != nil {
				listener, _ := record.ListenerAt(port)
				ready = fleet.ListenerApplied(record, listener) && listener.Identity.ID == generation
			}
			p.mu.Unlock()
			if ready {
				return nil
			}
		}
	}
}
