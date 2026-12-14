package daemon

import (
	"encoding/hex"
	"log/slog"

	"github.com/madebyentropy/tnl/internal/ingress"
)

func ingressEarlyCloseFields(run string, value ingress.EarlyClose, suppressed int64) []slog.Attr {
	fields := []slog.Attr{slog.String("ingress_run_id", run), slog.String("close_trigger", value.Reason), slog.Int64("suppressed", suppressed)}
	if observed := value.Inspection; observed != nil {
		fields = append(fields, slog.String("inspection_stage", observed.Stage), slog.Int("inspection_bytes", observed.Bytes),
			slog.Int("inspection_records", observed.Records), slog.String("inspection_result", value.Result))
		if value.NativeCode != "" {
			fields = append(fields, slog.String("native_code", value.NativeCode))
		}
		if observed.ClientHelloID != [16]byte{} {
			fields = append(fields, slog.String("client_hello_id", hex.EncodeToString(observed.ClientHelloID[:])))
		}
	}
	return fields
}
