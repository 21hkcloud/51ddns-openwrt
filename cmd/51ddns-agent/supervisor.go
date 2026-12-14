package main

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"reflect"
	"runtime"
	"time"
)

type policyStatus struct {
	State      string   `json:"policy_state"`
	Reason     string   `json:"reason"`
	Active     int      `json:"active_count"`
	Denied     int      `json:"denied_count"`
	Targets    []string `json:"active_targets"`
	Offline    int      `json:"offline_seconds"`
	Until      int64    `json:"lease_until"`
	NoNewPrivs bool     `json:"no_new_privs"`
}

func (a *agent) publish(plan *planStatus, online bool, state string, d decision, deadline time.Time) {
	if a.statusPath == "" {
		return
	}
	ps := policyStatus{State: state, Reason: d.reason, Active: len(d.targets), Denied: d.denied, Targets: append([]string{}, d.targets...), Offline: int(a.policy.offline / time.Second), NoNewPrivs: noNewPrivs()}
	if !deadline.IsZero() {
		ps.Until = deadline.Unix()
	}
	b, err := json.Marshal(localStatus{DeviceID: a.deviceID, Online: online, Plan: plan, UpdatedAt: time.Now().UTC(), policyStatus: ps})
	if err != nil || writeAtomic(a.statusPath, append(b, '\n'), false) != nil {
		slog.Warn("cannot update local status")
	}
}

type update struct {
	deviceID string
	configs  []relayConfiguration
	plan     *planStatus
	decision decision
	err      error
}

func (a *agent) request(ctx context.Context) (u update) {
	if a.deviceID == "" {
		if u.err = a.activate(ctx); u.err != nil {
			return
		}
	}
	u.deviceID = a.deviceID
	reply, err := a.fetch(ctx)
	if err != nil {
		u.err = err
		return
	}
	u.plan = reply.Plan
	u.configs, u.decision, u.err = a.authorize(ctx, reply.RelayConfigs)
	return
}

// A blocked HTTP request or DNS lookup must never extend an offline lease.
// Only the supervisor starts and stops children. The worker never runs frpc.
func (a *agent) run(ctx context.Context) error {
	runtime.LockOSThread() // Linux ties Pdeathsig to the creating thread.
	defer runtime.UnlockOSThread()
	workerCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var current []relayConfiguration
	var group []*managedProcess
	var exits <-chan processExit
	var d decision
	var plan *planStatus
	var deadline time.Time
	var expiry <-chan time.Time
	stop := func() {
		stopGroup(group)
		group = nil
		exits = nil
		current = nil
		expiry = nil
		deadline = time.Time{}
		d = decision{}
	}
	defer func() { stop(); a.publish(plan, false, "stopped", decision{}, time.Time{}) }()
	a.publish(nil, false, "starting", d, deadline)
	results := make(chan update, 1)
	refresh := time.NewTimer(0)
	defer refresh.Stop()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	var reportDone <-chan struct{}
	expired := false
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-refresh.C:
			snapshot := *a
			go func() {
				attempt, closeAttempt := context.WithTimeout(workerCtx, min(15*time.Second, a.policy.offline/2))
				defer closeAttempt()
				results <- snapshot.request(attempt)
			}()
		case <-reportDone:
			reportDone = nil
		case u := <-results:
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if a.deviceID == "" && u.deviceID != "" {
				a.deviceID = u.deviceID
			}
			refresh.Reset(a.refresh)
			if a.deviceID != "" && reportDone == nil {
				done := make(chan struct{})
				reportDone = done
				go func() { defer close(done); _ = a.reportIP(workerCtx) }()
			}
			if u.err != nil {
				switch {
				case errors.Is(u.err, errRevoked):
					stop()
					plan = nil
					a.publish(nil, false, "denied", decision{reason: "access_revoked"}, deadline)
				case errors.Is(u.err, errConfig):
					stop()
					a.publish(plan, false, "invalid", decision{reason: "invalid_config"}, deadline)
				case expired:
					a.publish(plan, false, "expired", decision{reason: "lease_expired"}, deadline)
				default:
					d.reason = "unreachable"
					a.publish(plan, false, "offline", d, deadline)
				}
				continue
			}
			expired = false
			plan = u.plan
			if !a.policy.stillPermitted(u.decision.targets) {
				stop()
				a.publish(plan, true, "denied", decision{reason: "interface_changed"}, deadline)
				continue
			}
			if !reflect.DeepEqual(current, u.configs) {
				stop()
				if len(u.configs) > 0 {
					var err error
					group, exits, err = a.startGroup(u.configs)
					if err != nil {
						stop()
						a.publish(plan, true, "error", decision{reason: "process_failed"}, deadline)
						continue
					}
					current = u.configs
				}
			}
			d = u.decision
			if len(group) > 0 {
				deadline = time.Now().Add(a.policy.offline)
				expiry = time.After(a.policy.offline)
			}
			a.publish(plan, true, d.state(a.policy), d, deadline)
		case <-expiry:
			stop()
			expired = true
			a.publish(plan, false, "expired", decision{reason: "lease_expired"}, deadline)
		case <-tick.C:
			if !a.policy.stillPermitted(d.targets) {
				stop()
				a.publish(plan, false, "denied", decision{reason: "interface_changed"}, deadline)
			}
		case <-exits:
			stop()
			a.publish(plan, false, "error", decision{reason: "process_failed"}, deadline)
		}
	}
}
