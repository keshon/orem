package relay

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os/signal"
	"syscall"
	"time"

	"github.com/keshon/orem/apps/internal/alerts"
	"github.com/keshon/orem/apps/internal/enrollment"
)

const gatewayCheckInterval = 24 * time.Hour
const gatewayRetryInterval = time.Hour
const signerWarningWindow = 90 * 24 * time.Hour

func runGatewayRenewal(cert, key string, signer signerFiles, name string, lifetime time.Duration, store enrollment.Store, observations, rotation string, checkInterval, overlap time.Duration) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	var lastRelayAlert string
	var lastRelayAlertAt time.Time
	check := func() error {
		var rotationErr error
		if rotation != "" {
			job := caRotation{dir: rotation, observations: observations, gatewayCert: cert, gatewayKey: key,
				gatewayName: name, signer: signer, store: store, lifetime: lifetime, overlap: overlap}
			rotationErr = job.advance(time.Now())
		}
		renewal := renewGatewayWithSigner(cert, key, signer, name, lifetime, false)
		signerHealth := checkSigner(signer, time.Now())
		if observations != "" {
			reportRelayCertificates(ctx, store, observations, &lastRelayAlert, &lastRelayAlertAt)
		}
		return errors.Join(renewal, signerHealth, rotationErr)
	}
	report := func(ctx context.Context, failure error) {
		log.Printf("gateway renewal check: %v", failure)
		err := alerts.Send(ctx, "NaiveProxy gateway renewal or CA rotation check failed\n"+failure.Error())
		if err != nil {
			log.Printf("renewal notification: %v", err)
		}
	}

	log.Print("checking the gateway certificate now and daily")
	checkGatewayOnSchedule(ctx, checkInterval, gatewayRetryInterval, check, report)
}

func checkSigner(signer signerFiles, now time.Time) error {
	pair, err := signer.load(now)
	if err != nil {
		return fmt.Errorf("load relay CA: %w", err)
	}
	if !pair.Leaf.NotAfter.After(now.Add(signerWarningWindow)) {
		return fmt.Errorf("relay CA expires at %s", pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func checkGatewayOnSchedule(ctx context.Context, interval, retry time.Duration, check func() error, report func(context.Context, error)) {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}

		delay := interval
		err := check()
		if err != nil {
			report(ctx, err)
			delay = retry
		}
		timer.Reset(delay)
	}
}

func reportRelayCertificates(ctx context.Context, store enrollment.Store, dir string, lastAlert *string, lastAlertAt *time.Time) {
	now := time.Now()
	warning, unknown := checkRelayCertificates(store, dir, now)
	if unknown != nil {
		log.Printf("relay certificate coverage: %v", unknown)
	}
	if warning == nil {
		*lastAlert = ""
		return
	}

	message := "NaiveProxy relay certificate warning\n" + warning.Error()
	if *lastAlert == message && now.Sub(*lastAlertAt) < gatewayCheckInterval {
		return
	}
	log.Print(message)
	err := alerts.Send(ctx, message)
	if err != nil {
		log.Printf("relay certificate notification: %v", err)
		return
	}
	*lastAlert = message
	*lastAlertAt = now
}
