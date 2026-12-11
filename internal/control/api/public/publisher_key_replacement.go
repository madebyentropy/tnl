package public

import (
	"encoding/base64"
	"net/http"
	"time"

	controlstate "github.com/madebyentropy/tnl/internal/control/state"
	"github.com/madebyentropy/tnl/internal/security/publisherproof"
	controlv1 "github.com/madebyentropy/tnl/pkg/api/control/public/v1"
)

func (h *handler) ReplacePublisherSigningKey(w http.ResponseWriter, r *http.Request, id controlv1.PublisherIdentityID, params controlv1.ReplacePublisherSigningKeyParams) {
	w.Header().Set("Cache-Control", "no-store")
	store, _, editor, ok := h.publisherEditor(w, r, params.TeamId)
	if !ok {
		return
	}
	if h.config.ControlURL == "" {
		writeProblem(w, http.StatusServiceUnavailable, controlv1.Unavailable, "publisher key replacement is unavailable")
		return
	}
	var body controlv1.ReplacePublisherSigningKeyRequest
	if decodeJSONLimited(w, r, &body, 32<<10) != nil {
		writeProblem(w, http.StatusBadRequest, controlv1.InvalidRequest, "invalid publisher key replacement")
		return
	}
	encoded, err := base64.RawURLEncoding.Strict().DecodeString(body.PublicKey)
	if err != nil || base64.RawURLEncoding.EncodeToString(encoded) != body.PublicKey {
		writeProblem(w, http.StatusBadRequest, controlv1.InvalidRequest, "invalid ML-DSA-65 public key")
		return
	}
	public, err := publisherproof.NewPublicKey(encoded)
	if err != nil {
		writeProblem(w, http.StatusBadRequest, controlv1.InvalidRequest, "invalid ML-DSA-65 public key")
		return
	}
	err = store.ReplacePublisherSigningKey(r.Context(), controlstate.ReplacePublisherSigningKeyRequest{
		TeamID: params.TeamId, PublisherIdentityID: id, EditorID: editor,
		ExpectedKeyID: body.ExpectedKeyId, KeyID: body.KeyId, PublicKey: public,
		Audience: h.config.ControlURL + "/v1/publisher-identities/" + id + "/signing-key",
		Proof:    body.Proof, Now: time.Now(),
	})
	if err != nil {
		publisherProblem(r.Context(), w, "replace publisher signing key", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
