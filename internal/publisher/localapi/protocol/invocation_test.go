package protocol

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestInvocationCannotPrintPrivateMaterial(t *testing.T) {
	const key = "private-test-key"
	var request Invocation
	if err := json.Unmarshal([]byte(`{"version":1,"invocation_id":"ivk_0123456789ABCDEFGHIJKL","owner":"0123456789abcdef0123456789abcdef","pid":1,"target":"http://127.0.0.1:3000","assigned_service":"web","certificate":{"certificate_pem":"leaf","private_key_pem":"`+key+`"}}`), &request); err != nil {
		t.Fatal(err)
	}
	printed := fmt.Sprintf("%s %v %+v %#v", request, request, request, request)
	if strings.Contains(printed, key) || strings.Contains(printed, request.Owner) {
		t.Fatal("private material appeared in printable request")
	}
	encoded, err := json.Marshal(request)
	if err != nil || !strings.Contains(string(encoded), key) || !strings.Contains(string(encoded), request.Owner) {
		t.Fatal("private IPC request lost its key or owner", err)
	}
}
