// package ecstask owns one ECS task's scale-in protection. all publications
// in a task share the same protection, including across service restarts.
package ecstask

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	json "encoding/json/v2"
)

const (
	// ECS can refuse to extend protection on the source revision after a
	// successful deployment. keep a full drain window in the last grant.
	protectionDuration = 2 * time.Hour
	drainDuration      = time.Hour
	refreshBefore      = drainDuration + 15*time.Minute
	operationTimeout   = 5 * time.Second
	maxRetry           = 30 * time.Second
)

var ErrProtection = errors.New("ecs: task scale-in protection unavailable")
var errDeploymentBlocked = errors.New("ecs: deployment blocked protection")

type agent struct {
	client   *http.Client
	endpoint string
}

// New uses the container agent injected by ECS, never a project setting.
func New(agentURI string) (*Protection, error) {
	u, err := url.Parse(agentURI)
	if err != nil || u.Scheme != "http" || u.Hostname() != "169.254.170.2" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, ErrProtection
	}
	a := agent{
		endpoint: strings.TrimSuffix(agentURI, "/") + "/task-protection/v1/state",
		client: &http.Client{
			Transport:     &http.Transport{DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	return newProtection(a.set), nil
}

func (a agent) set(ctx context.Context, enable bool) (time.Time, error) {
	body, err := json.Marshal(struct {
		Enabled bool `json:"ProtectionEnabled"`
		Minutes int  `json:"ExpiresInMinutes,omitzero"`
	}{enable, protectionMinutes(enable)})
	if err != nil {
		return time.Time{}, ErrProtection
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPut, a.endpoint, bytes.NewReader(body))
	if err != nil {
		return time.Time{}, ErrProtection
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := a.client.Do(request)
	if err != nil {
		return time.Time{}, errors.Join(ErrProtection, context.Cause(ctx))
	}
	defer response.Body.Close()
	var result struct {
		Failure *struct {
			Reason string `json:"Reason"`
		} `json:"failure"`
		Protection *struct {
			Enabled *bool     `json:"ProtectionEnabled"`
			Until   time.Time `json:"ExpirationDate"`
			Task    string    `json:"TaskArn"`
		} `json:"protection"`
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, 8193))
	if err != nil || len(data) > 8192 || json.Unmarshal(data, &result) != nil {
		return time.Time{}, ErrProtection
	}
	if result.Failure != nil && result.Failure.Reason == "DEPLOYMENT_BLOCKED" {
		return time.Time{}, errors.Join(ErrProtection, errDeploymentBlocked)
	}
	if response.StatusCode != http.StatusOK || result.Failure != nil ||
		result.Protection == nil || result.Protection.Task == "" || result.Protection.Enabled == nil || *result.Protection.Enabled != enable {
		return time.Time{}, ErrProtection
	}
	return result.Protection.Until, nil
}

func protectionMinutes(enable bool) int {
	if enable {
		return int(protectionDuration / time.Minute)
	}
	return 0
}

// Protection serializes updates through Run. waiters reserve their place
// before waking the worker, so a pending request keeps protection live.
type Protection struct {
	set func(context.Context, bool) (time.Time, error)

	mu        sync.Mutex
	users     int
	peak      int
	until     time.Time
	confirmed time.Time
	retired   bool
	blocked   bool
	withdraw  chan time.Time
	changed   chan struct{}
	wake      chan struct{}
}

func newProtection(set func(context.Context, bool) (time.Time, error)) *Protection {
	return &Protection{set: set, changed: make(chan struct{}), wake: make(chan struct{}, 1), withdraw: make(chan time.Time, 1)}
}

// Withdrawal delivers the task owner's latest safe drain deadline when ECS
// refuses further protection. the owner broadcasts it to all service runs.
func (p *Protection) Withdrawal() <-chan time.Time { return p.withdraw }

// TakePeak includes pending admissions, short visits between samples and
// idle sockets that stay open into the next interval. retired tasks no
// longer offer capacity and must not report an idle zero.
func (p *Protection) TakePeak() (int, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	peak := p.peak
	p.peak = p.users
	return peak, !p.blocked && !p.retired
}

func (p *Protection) signal() {
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Acquire returns a release function for exactly one physical visitor.
// the caller's setup deadline bounds the wait, not other visitors' work.
func (p *Protection) Acquire(ctx context.Context) (func(), error) {
	p.mu.Lock()
	p.users++
	p.peak = max(p.peak, p.users)
	if p.users == 1 {
		p.signal()
	}
	for !p.retired && !p.blocked && ctx.Err() == nil {
		if time.Until(p.until) > drainDuration+operationTimeout {
			p.mu.Unlock()
			return sync.OnceFunc(p.release), nil
		}
		changed := p.changed
		p.mu.Unlock()
		select {
		case <-ctx.Done():
		case <-changed:
		}
		p.mu.Lock()
	}
	p.mu.Unlock()
	p.release()
	return nil, errors.Join(ErrProtection, context.Cause(ctx))
}

func (p *Protection) release() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.users--
	if p.users == 0 {
		p.signal()
	}
}

func (p *Protection) update(ctx context.Context, enable bool) (time.Time, error) {
	call, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	until, err := p.set(call, enable)
	if err != nil || call.Err() != nil {
		return time.Time{}, errors.Join(err, context.Cause(call))
	}
	if enable && time.Until(until) <= refreshBefore {
		return time.Time{}, ErrProtection
	}
	return until, nil
}

func (p *Protection) withdrawAt(confirmed time.Time) {
	p.beginDrain(confirmed.Add(-operationTimeout), drainDuration)
}

// Retire fences all admissions together. the last confirmed protection,
// including during a renewal, bounds the drain of existing visitors.
func (p *Protection) Retire(duration time.Duration) {
	p.beginDrain(time.Time{}, duration)
}

func (p *Protection) beginDrain(deadline time.Time, duration time.Duration) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.blocked || p.retired {
		return
	}
	p.blocked = true
	close(p.changed)
	p.changed = make(chan struct{})
	now := time.Now()
	if deadline.IsZero() {
		deadline = now.Add(min(duration, drainDuration))
		if bound := p.confirmed.Add(-operationTimeout); p.users > 0 && !p.confirmed.IsZero() && bound.Before(deadline) {
			deadline = bound
		}
	}
	if deadline.Before(now) {
		deadline = now
	} else if deadline.After(now.Add(drainDuration)) {
		deadline = now.Add(drainDuration)
	}
	p.withdraw <- deadline
}

// Run belongs to the task owner. stop it only after all service runs join.
// renewal failure fences new work; a subsequent success reopens admission.
func (p *Protection) Run(ctx context.Context) (result error) {
	mayBeProtected := false
	var confirmed time.Time
	var retry time.Duration
	defer func() {
		p.mu.Lock()
		p.retired = true
		close(p.changed)
		p.mu.Unlock()
		if mayBeProtected {
			_, err := p.update(context.WithoutCancel(ctx), false)
			result = errors.Join(result, err)
		}
	}()
	for ctx.Err() == nil {
		p.mu.Lock()
		protect := p.users > 0
		// subtract from the expiry, not the duration: Until(zero) saturates
		// at the minimum duration and subtracting again would wrap.
		delay := time.Until(p.until.Add(-refreshBefore))
		update := protect && !p.blocked && delay <= 0 || !protect && mayBeProtected
		renew := protect && !p.blocked
		if update {
			// a new arrival cannot use an old confirmation while a clear or
			// renewal is in flight. agent I/O never holds the admission lock.
			p.until = time.Time{}
		}
		p.mu.Unlock()
		if update {
			mayBeProtected = true
			until, err := p.update(ctx, protect)
			if err != nil {
				retry = min(maxRetry, max(time.Second, 2*retry))
				// stop before another attempt could consume the drain reserve.
				// the first acquisition has no visitors to drain and is bounded
				// by each caller's setup deadline.
				if protect && (errors.Is(err, errDeploymentBlocked) ||
					!confirmed.IsZero() && time.Until(confirmed) <= drainDuration+retry+2*operationTimeout) {
					p.withdrawAt(confirmed)
					continue
				}
				timer := time.NewTimer(retry)
				select {
				case <-ctx.Done():
					timer.Stop()
				case <-p.wake:
					timer.Stop()
				case <-timer.C:
				}
				continue
			}
			mayBeProtected = protect
			retry = 0
			confirmed = time.Time{}
			p.mu.Lock()
			if protect {
				p.until = until
				confirmed = until
			}
			p.confirmed = confirmed
			close(p.changed)
			p.changed = make(chan struct{})
			p.mu.Unlock()
			continue
		}
		var tick <-chan time.Time
		var timer *time.Timer
		if renew {
			timer = time.NewTimer(delay)
			tick = timer.C
		}
		select {
		case <-ctx.Done():
		case <-p.wake:
		case <-tick:
		}
		if timer != nil {
			timer.Stop()
		}
	}
	return nil
}
