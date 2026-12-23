package openconnect

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestWaitReadyUnattendedReportsInteractiveAuth(t *testing.T) {
	client := &Client{
		auth:         newClientAuthentication(ClientOptions{}),
		tunnel:       newTunnelPublisher(ClientOptions{}),
		stateChanged: make(chan struct{}),
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	go func() {
		challenges := &client.auth.challenges
		challenges.access.Lock()
		challenges.setPendingLocked(&pendingAuthChallenge{challenge: AuthChallenge{Form: &AuthForm{}}})
		challenges.access.Unlock()
	}()
	if err := client.WaitReadyUnattended(ctx); !errors.Is(err, ErrInteractiveAuthRequired) {
		t.Fatalf("unpublished endpoint waited for an unreachable auth response: %v", err)
	}
	wait, stop := context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer stop()
	if err := client.WaitReady(wait); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ordinary readiness stopped waiting for interaction: %v", err)
	}
	if client.PendingAuthChallenge() == nil {
		t.Fatal("readiness wait removed the pending challenge")
	}
}

type readyWaitSession struct{ clientSession }

func (readyWaitSession) Ready() bool { return true }

func TestWaitReadyUnattendedAcceptsCSTP(t *testing.T) {
	client := &Client{
		auth:           newClientAuthentication(ClientOptions{}),
		tunnel:         newTunnelPublisher(ClientOptions{}),
		stateChanged:   make(chan struct{}),
		currentSession: readyWaitSession{},
		output:         &sessionOutput{},
	}
	client.tunnel.transport = TransportCSTP
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if err := client.WaitReadyUnattended(ctx); err != nil {
		t.Fatal("ready CSTP session rejected:", err)
	}
}
