//go:build !js || !wasm

package observability

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
)

var ecsTaskARN = regexp.MustCompile(`^arn:(?:aws|aws-us-gov|aws-cn):ecs:[a-z0-9-]+:[0-9]{12}:task/(?:[A-Za-z0-9_-]+/)?([a-f0-9]{32})$`)

// task identity lets external inventory distinguish replacements, without
// putting credentials or network addresses in telemetry. unavailable metadata
// never blocks startup for more than the bounded deadline or gates readiness.
func ecsTaskAttribute(role Role) []attribute.KeyValue {
	if runtime.GOOS != "linux" || role != RoleControl && role != RoleIngress && role != RoleRelay && role != RoleStandalone {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	return readECSTaskAttribute(ctx, os.Getenv("ECS_CONTAINER_METADATA_URI_V4"), &http.Transport{Proxy: nil, DisableKeepAlives: true})
}

func readECSTaskAttribute(ctx context.Context, uri string, transport http.RoundTripper) []attribute.KeyValue {
	endpoint, err := url.Parse(uri)
	if err != nil || endpoint.Scheme != "http" || endpoint.Host != "169.254.170.2" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || !strings.HasPrefix(endpoint.Path, "/v4/") {
		return nil
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimSuffix(endpoint.String(), "/")+"/task", nil)
	if err != nil {
		return nil
	}
	client := &http.Client{
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	response, err := client.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	var body struct{ TaskARN string }
	data, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	if err != nil || len(data) > 64<<10 || response.StatusCode != http.StatusOK || json.Unmarshal(data, &body) != nil {
		return nil
	}
	match := ecsTaskARN.FindStringSubmatch(body.TaskARN)
	if match == nil {
		return nil
	}
	return []attribute.KeyValue{attribute.String("aws.ecs.task.id", match[1])}
}
