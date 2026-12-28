// SPDX-License-Identifier: Apache-2.0
package app

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"time"

	"github.com/charmbracelet/log"

	"github.com/Work-Fort/Nexus/internal/domain"
)

const (
	// healthRecovered is how long a VM has to stay healthy before its earlier
	// health restarts are forgotten.
	healthRecovered = 10 * time.Minute
	// A VM is not restarted for its health again until it has been up this long,
	// doubling with every restart.
	healthBackoffInitial = 5 * time.Minute
	healthBackoffMax     = time.Hour
)

type checkOutcome int

const (
	checkSkipped checkOutcome = iota // says nothing about the VM or the check
	checkHealthy
	checkFailed   // the VM answered that it is broken, or refused to answer
	checkTimedOut // no answer in time; the VM may only be busy
	checkError    // the check could not be carried out
)

type checkResult struct {
	outcome checkOutcome
	detail  string
}

// healthMonitor checks one VM from one start until it stops. Everything below
// cancelTimer belongs to the goroutine that runs the current check; there is
// never more than one.
type healthMonitor struct {
	check       domain.HealthCheck
	ctx         context.Context
	cancel      context.CancelFunc
	startedAt   time.Time
	notBefore   time.Time // earliest next health restart
	cancelTimer func()    // guarded by VMService.healthMu

	healthySince time.Time // zero unless the last check was healthy
	thresholds   healthThresholds
}

// healthThresholds counts what happened since the last healthy answer. Failures
// and timeouts have a threshold each, and neither resets the other, so a VM
// that alternates between them still reaches one.
type healthThresholds struct {
	failures int
	timeouts int
	// silent is the time without a healthy answer since the first timeout,
	// leaving out the time in which checks could not be carried out.
	silent    time.Duration
	lastEnded time.Time
}

// observe adds an unhealthy result and reports whether a threshold of c has been
// reached.
func (t *healthThresholds) observe(c *domain.HealthCheck, outcome checkOutcome, began, ended time.Time) bool {
	from := t.lastEnded
	t.lastEnded = ended
	switch outcome {
	case checkFailed:
		t.failures++
	case checkTimedOut:
		if t.timeouts++; t.timeouts == 1 {
			from = began
		}
	default:
		return false
	}
	if t.timeouts > 0 {
		t.silent += ended.Sub(from)
	}
	return t.failures >= c.FailureThreshold ||
		(t.timeouts > 1 && t.silent >= time.Duration(c.TimeoutThresholdSec)*time.Second)
}

// StartHealthMonitor begins checking the running VMs that have a health check,
// and those that start later, until ctx ends. Call it after RestoreVMs.
func (s *VMService) StartHealthMonitor(ctx context.Context) {
	s.healthMu.Lock()
	s.healthCtx = ctx
	s.healthMu.Unlock()
	vms, err := s.store.List(ctx, domain.VMFilter{})
	if err != nil {
		log.Error("health monitor: list vms", "err", err)
		return
	}
	for _, vm := range vms {
		if vm.NodeID != "" && s.nodeID() != "" && vm.NodeID != s.nodeID() {
			continue // another node's VM, replicated into this store
		}
		if vm.State == domain.VMStateRunning {
			s.armHealth(vm)
		}
	}
}

// armHealth begins checking vm, which has just started, replacing any earlier
// monitor. Without a health check it only ends that one.
func (s *VMService) armHealth(vm *domain.VM) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if old := s.healthMonitors[vm.ID]; old != nil {
		s.disarmHealthLocked(vm.ID, old)
	}
	if vm.HealthCheck == nil || s.healthCtx == nil || s.healthCtx.Err() != nil {
		return
	}
	m := &healthMonitor{check: *vm.HealthCheck, startedAt: s.clock.now()}
	m.notBefore = m.startedAt.Add(healthBackoff(vm.Health.Restarts))
	m.ctx, m.cancel = context.WithCancel(s.healthCtx)
	s.healthMonitors[vm.ID] = m
	s.scheduleCheckLocked(vm.ID, m)
}

// healthBackoff is how long a VM has to be up after its nth health restart
// before the next one.
func healthBackoff(restarts int) time.Duration {
	if restarts <= 0 {
		return 0
	}
	d := healthBackoffInitial
	for i := 1; i < restarts && d < healthBackoffMax; i++ {
		d *= 2
	}
	return min(d, healthBackoffMax)
}

// disarmHealth ends m, unless it was replaced already.
func (s *VMService) disarmHealth(id string, m *healthMonitor) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	s.disarmHealthLocked(id, m)
}

func (s *VMService) disarmHealthLocked(id string, m *healthMonitor) {
	if s.healthMonitors[id] != m {
		return
	}
	delete(s.healthMonitors, id)
	m.cancel()
	m.cancelTimer()
}

func (s *VMService) healthArmed(id string, m *healthMonitor) bool {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	return s.healthMonitors[id] == m && m.ctx.Err() == nil
}

func (s *VMService) scheduleCheckLocked(id string, m *healthMonitor) {
	m.cancelTimer = s.clock.after(time.Duration(m.check.IntervalSec)*time.Second, func() {
		s.healthActive.Add(1)
		go s.runCheck(id, m)
	})
}

// runCheck carries out one check of VM id, acts on the result and schedules the
// next check, so checks of one VM never overlap.
func (s *VMService) runCheck(id string, m *healthMonitor) {
	defer s.healthActive.Add(-1)
	defer func() {
		s.healthMu.Lock()
		defer s.healthMu.Unlock()
		if s.healthMonitors[id] == m && m.ctx.Err() == nil {
			s.scheduleCheckLocked(id, m)
		}
	}()

	// Read afresh: the VM's address may have changed.
	vm, err := s.store.Get(m.ctx, id)
	if err != nil {
		s.healthStoreError(id, m, err)
		return
	}
	if !s.checkable(vm, m) {
		return
	}
	began := s.clock.now()
	res := s.checkVM(m, vm)
	ended := s.clock.now()
	if res.outcome == checkSkipped {
		return
	}

	unlock, err := s.lockVM(m.ctx, id)
	if err != nil {
		return
	}
	defer unlock()
	if !s.healthArmed(id, m) {
		return
	}
	if vm, err = s.store.Get(m.ctx, id); err != nil {
		s.healthStoreError(id, m, err)
		return
	}
	// A VM that was told to stop during the check may well have failed it.
	if s.checkable(vm, m) {
		s.recordCheck(vm, m, res, began, ended)
	}
}

func (s *VMService) healthStoreError(id string, m *healthMonitor, err error) {
	if errors.Is(err, domain.ErrNotFound) {
		s.disarmHealth(id, m)
	} else if m.ctx.Err() == nil {
		log.Warn("health check: load vm", "id", id, "err", err)
	}
}

// checkable reports whether vm is to be checked now. A stopped VM ends m; the
// next start begins a new one.
func (s *VMService) checkable(vm *domain.VM, m *healthMonitor) bool {
	if vm.State != domain.VMStateRunning {
		s.disarmHealth(vm.ID, m)
		return false
	}
	// A paused VM can't answer, and a held one must not be restarted.
	if vm.DrainDeadline != nil || vm.StopHold || vm.Held || vm.Paused || s.isStopping(vm.ID) {
		m.thresholds, m.healthySince = healthThresholds{}, time.Time{}
		return false
	}
	return true
}

// checkVM probes vm within the check's timeout.
func (s *VMService) checkVM(m *healthMonitor, vm *domain.VM) checkResult {
	timeout := time.Duration(m.check.TimeoutSec) * time.Second

	// The VM's own exit is for the crash monitor, and a runtime that does not
	// answer is not the VM's fault.
	ctx, done := s.withClockTimeout(m.ctx, timeout)
	running, err := s.runtime.TaskRunning(ctx, vm.ID)
	done()
	switch {
	case m.ctx.Err() != nil:
		return checkResult{}
	case err != nil:
		return checkResult{checkError, fmt.Sprintf("inspect the vm: %v", err)}
	case !running:
		return checkResult{}
	}

	ctx, done = s.withClockTimeout(m.ctx, timeout)
	defer done()
	res := s.healthProbe(ctx, vm, &m.check)
	if m.ctx.Err() != nil {
		return checkResult{}
	}
	if res.outcome != checkHealthy && ctx.Err() != nil {
		return checkResult{checkTimedOut, fmt.Sprintf("no answer within %v", timeout)}
	}
	return res
}

// withClockTimeout is context.WithTimeout on the service's clock.
func (s *VMService) withClockTimeout(parent context.Context, d time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithCancel(parent)
	stop := s.clock.after(d, cancel)
	return ctx, func() { stop(); cancel() }
}

// recordCheck stores what a check of vm found, and restarts vm or gives up on it
// when a threshold was reached. The caller holds the VM's lock.
func (s *VMService) recordCheck(vm *domain.VM, m *healthMonitor, res checkResult, began, ended time.Time) {
	st, before := &vm.Health, vm.Health
	if st.State == "" {
		st.State = domain.HealthStateStarting
	}
	reached := false
	switch res.outcome {
	case checkHealthy:
		m.thresholds = healthThresholds{}
		if m.healthySince.IsZero() {
			m.healthySince = ended
		}
		st.State, st.LastError = domain.HealthStateHealthy, ""
		if ended.Sub(m.healthySince) >= healthRecovered {
			st.Restarts, st.GaveUp = 0, false
		}
	case checkError:
		m.healthySince = time.Time{}
		m.thresholds.observe(&m.check, res.outcome, began, ended)
		st.State, st.LastError = domain.HealthStateError, res.detail
	default:
		m.healthySince = time.Time{}
		st.LastFailure, st.LastFailureAt, st.LastError = res.detail, ended.Round(0), ""
		if st.State == domain.HealthStateError {
			st.State = domain.HealthStateStarting
		}
		if !began.Before(m.startedAt.Add(time.Duration(m.check.StartPeriodSec) * time.Second)) {
			reached = m.thresholds.observe(&m.check, res.outcome, began, ended)
		}
		if reached {
			st.State = domain.HealthStateUnhealthy
		}
	}
	// An observe-only check never restarts the VM, so it never gives up either.
	restarts := reached && !m.check.ObserveOnly
	giveUp := restarts && !st.GaveUp && st.Restarts >= m.check.MaxRestarts
	if giveUp {
		st.GaveUp = true
	}
	if *st != before {
		if err := s.store.SetHealthStatus(m.ctx, vm.ID, *st); err != nil {
			// Not acted on either, so that a limit that can't be stored is not
			// exceeded. The next check tries again.
			log.Error("health check: store status", "id", vm.ID, "err", err)
			return
		}
	}
	if st.State != before.State {
		s.healthStateChanged(vm, ended)
	}
	if giveUp {
		log.Error("vm still unhealthy, giving up on restarting it", "id", vm.ID, "name", vm.Name, "restarts", st.Restarts, "reason", res.detail)
		s.publishEvent(s.vmEvent(VMEventGaveUp, vm, nil, GaveUpReasonHealth, ended))
	}
	if restarts && !st.GaveUp && !ended.Before(m.notBefore) {
		s.beginHealthRestart(m, vm, res.detail)
	}
}

func (s *VMService) healthStateChanged(vm *domain.VM, at time.Time) {
	st := vm.Health
	switch st.State {
	case domain.HealthStateHealthy:
		log.Info("vm healthy", "id", vm.ID, "name", vm.Name)
		s.publishEvent(s.vmEvent(VMEventHealthy, vm, nil, "", at))
	case domain.HealthStateUnhealthy:
		log.Warn("vm unhealthy", "id", vm.ID, "name", vm.Name, "reason", st.LastFailure)
		s.publishEvent(s.vmEvent(VMEventUnhealthy, vm, nil, st.LastFailure, at))
	case domain.HealthStateError:
		log.Warn("vm health check could not be carried out", "id", vm.ID, "name", vm.Name, "err", st.LastError)
		s.publishEvent(s.vmEvent(VMEventHealthError, vm, nil, st.LastError, at))
	}
}

// beginHealthRestart stops vm with its normal grace period and starts it again
// in the background. It holds the VM's one pending restart from the start, so
// no crash restart can run beside it, and anything that cancels a pending
// restart, such as an explicit stop, also keeps the VM from being started. The
// caller holds the VM's lock.
func (s *VMService) beginHealthRestart(m *healthMonitor, vm *domain.VM, reason string) {
	p := &pendingRestart{health: true, recorded: true, strategy: vm.RestartStrategy, cancel: func() {}}
	if !s.claimRestart(m.ctx, vm.ID, p) {
		return
	}
	before := vm.Health
	vm.Health.Restarts++
	vm.Health.Restarting = true
	if err := s.store.SetHealthStatus(m.ctx, vm.ID, vm.Health); err != nil {
		s.dropRestart(vm.ID, p)
		log.Error("health restart: store status", "id", vm.ID, "err", err)
		return
	}
	st, err := s.startStop(m.ctx, vm, s.clock.now().Add(vm.StopGrace()), false, false)
	if err != nil {
		s.dropRestart(vm.ID, p)
		s.storeHealth(vm.ID, before)
		log.Error("health restart: stop vm", "id", vm.ID, "err", err)
		return
	}
	s.countRestart(vm.ID, true)
	log.Warn("restarting unhealthy vm", "id", vm.ID, "name", vm.Name, "reason", reason, "restart", vm.Health.Restarts, "max", m.check.MaxRestarts)
	s.publishEvent(s.vmEvent(VMEventHealthRestart, vm, nil, reason, s.clock.now()))
	s.disarmHealth(vm.ID, m)
	// Not m's context, which ended with m.
	s.healthActive.Add(1)
	go s.finishHealthRestart(s.monitorCtx(), vm.ID, st, p)
}

func (s *VMService) monitorCtx() context.Context {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	return s.healthCtx
}

// finishHealthRestart starts VM id once the stop st is over, unless p was
// cancelled.
func (s *VMService) finishHealthRestart(ctx context.Context, id string, st *vmStop, p *pendingRestart) {
	defer s.healthActive.Add(-1)
	<-st.done
	if st.err == nil {
		s.runRestart(ctx, id, p)
		return
	}
	if errors.Is(st.err, errStopsClosed) {
		return // the next daemon process carries on
	}
	unlock, err := s.lockVM(ctx, id)
	if err != nil {
		return
	}
	defer unlock()
	if !s.dropRestart(id, p) {
		return
	}
	log.Error("health restart: vm did not stop", "id", id, "err", st.err)
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		log.Error("health restart: load vm", "id", id, "err", err)
		return
	}
	vm.Health.Restarting = false
	s.storeHealth(id, vm.Health)
	if vm.State == domain.VMStateRunning {
		s.armHealth(vm)
	}
}

// resumeHealthRestart carries on with a health restart that an earlier daemon
// process began. st is the resumed stop, or nil if the VM has stopped.
func (s *VMService) resumeHealthRestart(ctx context.Context, vm *domain.VM, st *vmStop) {
	if observeOnly(vm) {
		// Never resumed: the check no longer restarts the VM.
		log.Info("not resuming health restart of observe-only vm", "id", vm.ID, "name", vm.Name)
		s.endHealthRestart(vm.ID)
		return
	}
	p := &pendingRestart{health: true, recorded: true, strategy: vm.RestartStrategy, cancel: func() {}}
	log.Info("resuming health restart", "id", vm.ID, "name", vm.Name)
	if st == nil {
		s.scheduleRestart(ctx, vm.ID, p, false)
	} else if s.claimRestart(ctx, vm.ID, p) {
		s.healthActive.Add(1)
		go s.finishHealthRestart(ctx, vm.ID, st, p)
	}
}

// healthRestartPending reports whether VM id has a pending health restart.
func (s *VMService) healthRestartPending(id string) bool {
	s.restartsMu.Lock()
	defer s.restartsMu.Unlock()
	p := s.restartsPending[id]
	return p != nil && p.health
}

// observeOnly reports whether vm's health check never restarts it.
func observeOnly(vm *domain.VM) bool {
	return vm.HealthCheck != nil && vm.HealthCheck.ObserveOnly
}

// storeHealth stores a status that has to be stored even if the caller is
// being cancelled.
func (s *VMService) storeHealth(id string, st domain.HealthStatus) {
	ctx, cancel := context.WithTimeout(context.Background(), stopRecordTimeout)
	defer cancel()
	if err := s.store.SetHealthStatus(ctx, id, st); err != nil {
		log.Error("store health status", "id", id, "err", err)
	}
}

// endHealthRestart records that VM id is no longer being restarted for its
// health.
func (s *VMService) endHealthRestart(id string) {
	ctx, cancel := context.WithTimeout(context.Background(), stopRecordTimeout)
	defer cancel()
	vm, err := s.store.Get(ctx, id)
	if err != nil {
		if !errors.Is(err, domain.ErrNotFound) {
			log.Error("end health restart: load vm", "id", id, "err", err)
		}
		return
	}
	if vm.Health.Restarting {
		vm.Health.Restarting = false
		s.storeHealth(id, vm.Health)
	}
}

// UpdateHealthCheck sets a VM's health check, or removes it if check is nil. It
// forgets earlier health restarts. If the VM is running, the start period
// begins again. Setting a command also needs permission to run commands in the
// VM.
func (s *VMService) UpdateHealthCheck(ctx context.Context, ref string, check *domain.HealthCheck) (*domain.VM, error) {
	if check != nil {
		var err error
		if check, err = check.Normalize(); err != nil {
			return nil, err
		}
	}
	vm, err := s.resolveToChange(ctx, ref, capVMLaunch)
	if err != nil {
		return nil, err
	}
	if check != nil && len(check.Command) > 0 {
		if p, pe := s.CallerPolicy(ctx); !pe.VMExecAccess(p, ref).Allows(vm.Owner, vm.Tags) {
			return nil, fmt.Errorf("a health check that runs a command needs %s for that VM: %w", capVMExec, domain.ErrForbidden)
		}
	}
	unlock, err := s.lockVM(ctx, vm.ID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	if vm, err = s.store.Get(ctx, vm.ID); err != nil {
		return nil, err
	}
	// A health restart under way would carry on regardless of the new check.
	if check != nil && check.ObserveOnly && (vm.Health.Restarting || s.healthRestartPending(vm.ID)) {
		return nil, fmt.Errorf("vm is being restarted for its health; set an observe-only check once it runs again: %w", domain.ErrInvalidState)
	}
	if err := s.store.UpdateHealthCheck(ctx, vm.ID, check); err != nil {
		return nil, fmt.Errorf("store update health check: %w", err)
	}
	vm.HealthCheck = check
	vm.Health = domain.HealthStatus{Restarting: vm.Health.Restarting}
	if err := s.store.SetHealthStatus(ctx, vm.ID, vm.Health); err != nil {
		return nil, fmt.Errorf("store reset health status: %w", err)
	}
	if vm.State == domain.VMStateRunning && !vm.Health.Restarting {
		s.armHealth(vm)
	}
	log.Info("health check updated", "id", vm.ID, "enabled", check != nil)
	return s.visible(ctx, vm), nil
}

// probeHealth carries out vm's check c once.
func (s *VMService) probeHealth(ctx context.Context, vm *domain.VM, c *domain.HealthCheck) checkResult {
	if c.HTTP != nil {
		return probeHTTP(ctx, vm.IP, c.HTTP)
	}
	// No output: nothing reads it, and a child process left holding it open
	// would keep the check from ending.
	code, err := s.runtime.ExecStream(ctx, vm.ID, c.Command, nil, nil)
	switch {
	case err != nil:
		return checkResult{checkError, fmt.Sprintf("run the command: %v", err)}
	case code == 0:
		return checkResult{outcome: checkHealthy}
	case c.IsFailureExitCode(code):
		return checkResult{checkFailed, fmt.Sprintf("exit code %d", code)}
	default:
		return checkResult{checkError, fmt.Sprintf("exit code %d does not count as a failure", code)}
	}
}

// healthHTTP talks to the VM directly: no proxy, no redirects, and a new
// connection for every check.
var healthHTTP = &http.Client{
	Transport: &http.Transport{
		DialContext:            (&net.Dialer{}).DialContext,
		DisableKeepAlives:      true,
		MaxResponseHeaderBytes: 64 << 10,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

func probeHTTP(ctx context.Context, ip string, c *domain.HTTPHealthCheck) checkResult {
	if ip == "" {
		return checkResult{checkError, "the vm has no address"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+net.JoinHostPort(ip, strconv.Itoa(c.Port))+c.Path, nil)
	if err != nil {
		return checkResult{checkError, err.Error()}
	}
	req.Header.Set("User-Agent", "nexus-health-check")
	resp, err := healthHTTP.Do(req)
	if err != nil {
		return classifyHTTPError(err)
	}
	resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return checkResult{checkFailed, fmt.Sprintf("HTTP status %d", resp.StatusCode)}
	}
	return checkResult{outcome: checkHealthy}
}

// classifyHTTPError tells a VM that does not work from one that is silent and
// from a problem on this host.
func classifyHTTPError(err error) checkResult {
	var errno syscall.Errno
	var op *net.OpError
	switch {
	case !errors.As(err, &errno):
		// The connection was closed, or the answer was not HTTP.
		return checkResult{checkFailed, "no valid HTTP answer"}
	case errno == syscall.ECONNREFUSED:
		return checkResult{checkFailed, "connection refused"}
	case errno == syscall.EHOSTUNREACH, errno == syscall.EHOSTDOWN, errno == syscall.ETIMEDOUT:
		// The VM's network stack did not react, as when it is very busy.
		return checkResult{checkTimedOut, errno.Error()}
	case errors.As(err, &op) && op.Op == "dial" && errno != syscall.ECONNRESET:
		return checkResult{checkError, "connect to the vm: " + errno.Error()}
	default:
		return checkResult{checkFailed, errno.Error()}
	}
}
