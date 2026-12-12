package benchworkload

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"
)

const transferPath = "/transfer"
const maximumTransferBytes = 64 << 20

// Transfer measures a fixed-size, unpaced transfer on a prepared TLS connection.
func (s *HTTPSession) Transfer(ctx context.Context, origin, direction string, size int64) (time.Duration, error) {
	if size < 1 || size > maximumTransferBytes || direction != "upload" && direction != "download" {
		return 0, errors.New("invalid reference transfer")
	}
	endpoint, err := url.Parse(origin)
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" {
		return 0, errors.New("transfer requires an HTTPS origin")
	}
	endpoint.Path, endpoint.RawPath = transferPath, ""
	endpoint.RawQuery = "bytes=" + strconv.FormatInt(size, 10)
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	method := http.MethodGet
	var body io.Reader
	if direction == "upload" {
		method, body = http.MethodPost, &transferReader{remaining: size}
	}
	request, err := http.NewRequestWithContext(bounded, method, endpoint.String(), body)
	if err != nil {
		return 0, err
	}
	if body != nil {
		request.ContentLength = size
	}
	started := time.Now()
	response, err := s.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK || response.TLS == nil || len(response.TLS.VerifiedChains) == 0 || response.Header.Get("X-TNL-Bench-Host") != endpoint.Host {
		return 0, errors.New("unverified transfer response")
	}
	if direction == "upload" {
		_, err = io.Copy(io.Discard, response.Body)
		if response.Header.Get(bandwidthBytesHeader) != strconv.FormatInt(size, 10) {
			err = errors.Join(err, errors.New("transfer upload acknowledgement mismatch"))
		}
	} else {
		verifier := &payloadVerifier{}
		_, err = io.Copy(verifier, response.Body)
		if verifier.Bytes() != size {
			err = errors.Join(err, fmt.Errorf("transfer received %d bytes, want %d", verifier.Bytes(), size))
		}
	}
	return time.Since(started), err
}

func serveTransfer(w http.ResponseWriter, r *http.Request) {
	size, err := strconv.ParseInt(r.URL.Query().Get("bytes"), 10, 64)
	if err != nil || size < 1 || size > maximumTransferBytes {
		http.Error(w, "invalid transfer size", http.StatusBadRequest)
		return
	}
	switch r.Method {
	case http.MethodPost:
		verifier := &payloadVerifier{}
		if r.ContentLength != size {
			http.Error(w, "invalid transfer length", http.StatusBadRequest)
			return
		}
		if _, err := io.Copy(verifier, io.LimitReader(r.Body, size+1)); err != nil || verifier.Bytes() != size {
			http.Error(w, "invalid transfer payload", http.StatusBadRequest)
			return
		}
		w.Header().Set(bandwidthBytesHeader, strconv.FormatInt(size, 10))
	case http.MethodGet:
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		_, _ = io.Copy(w, &transferReader{remaining: size})
	default:
		w.WriteHeader(http.StatusMethodNotAllowed)
	}
}

type transferReader struct {
	remaining, offset int64
}

func (r *transferReader) Read(buffer []byte) (int, error) {
	if r.remaining == 0 {
		return 0, io.EOF
	}
	count := min(int64(len(buffer)), r.remaining)
	for index := range int(count) {
		buffer[index] = byte(r.offset + int64(index))
	}
	r.remaining -= count
	r.offset += count
	return int(count), nil
}
