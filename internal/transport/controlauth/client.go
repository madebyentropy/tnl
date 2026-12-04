// Package controlauth owns HTTP enrollment and process credentials for private
// control clients. callers own process registration, leases and shutdown.
package controlauth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/madebyentropy/tnl/internal/httpclient"
	"github.com/madebyentropy/tnl/internal/serverhttp"
	processv1 "github.com/madebyentropy/tnl/pkg/api/control/private/process/v1"
)

type Client struct {
	base       *http.Client
	enrollment *processv1.Client
	credential string
	token      atomic.Pointer[string]
	mu         sync.Mutex
	request    []byte
	result     processv1.ProcessEnrollment
}

func New(endpoint, credential string, base *http.Client) (*Client, error) {
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Host == "" || address.User != nil ||
		address.RawQuery != "" || address.Fragment != "" || base == nil || credential == "" {
		return nil, errors.New("process enrollment requires a private control HTTPS endpoint, credential and HTTP client")
	}
	secured, err := httpclient.PostQuantum(base)
	if err != nil {
		return nil, err
	}
	copy := *secured
	copy.Timeout = 30 * time.Second
	copy.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	generated, err := processv1.NewClient(endpoint, processv1.WithHTTPClient(&copy))
	if err != nil {
		return nil, err
	}
	return &Client{base: &copy, enrollment: generated, credential: credential}, nil
}

func (c *Client) Do(r *http.Request) (*http.Response, error) {
	token := c.token.Load()
	if token == nil {
		return nil, errors.New("process has not enrolled")
	}
	copy := r.Clone(r.Context())
	copy.Header.Set("Authorization", "Bearer "+*token)
	return c.base.Do(copy)
}

// Enroll is retryable with the same request. a successful client never enrolls a
// second identity, run or registration, even after its credential is rejected.
func (c *Client) Enroll(ctx context.Context, request processv1.ProcessEnrollmentRequest) (processv1.ProcessEnrollment, error) {
	body, err := json.Marshal(request)
	if err != nil {
		return processv1.ProcessEnrollment{}, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.request != nil {
		if !bytes.Equal(c.request, body) {
			return processv1.ProcessEnrollment{}, errors.New("process enrollment changed within a process run")
		}
		result := c.result
		result.ServicePortRanges = slices.Clone(result.ServicePortRanges)
		return result, nil
	}
	response, err := c.enrollment.EnrollProcess(ctx, request, func(_ context.Context, r *http.Request) error {
		r.Header.Set("Authorization", "Bearer "+c.credential)
		return nil
	})
	if err != nil {
		return processv1.ProcessEnrollment{}, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, (2<<20)+1))
	if err != nil {
		return processv1.ProcessEnrollment{}, err
	}
	if len(data) > 2<<20 {
		return processv1.ProcessEnrollment{}, errors.New("process enrollment response is too large")
	}
	response.Body = io.NopCloser(bytes.NewReader(data))
	wire, err := processv1.ParseEnrollProcessResponse(response)
	if err != nil {
		return processv1.ProcessEnrollment{}, err
	}
	if wire.JSON200 == nil {
		return processv1.ProcessEnrollment{}, serverhttp.NewProblemError(response.StatusCode, "unauthenticated", "process enrollment was not accepted")
	}
	result := *wire.JSON200
	if len(result.Credential) < 32 || len(result.Credential) > 4096 || result.ServicePortRanges == nil {
		return processv1.ProcessEnrollment{}, errors.New("process enrollment response is invalid")
	}
	c.request, c.result = body, result
	c.token.Store(&result.Credential)
	result.ServicePortRanges = slices.Clone(result.ServicePortRanges)
	return result, nil
}
