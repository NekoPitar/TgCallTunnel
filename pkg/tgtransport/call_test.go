package tgtransport

import (
	"errors"
	"testing"

	"github.com/gotd/td/tgerr"
)

func TestClassifyErrorPeerFloodAndOthers(t *testing.T) {
	kind, wait := ClassifyError(tgerr.New(400, "PEER_FLOOD"))
	if kind != ErrPeerFlood || wait <= 0 {
		t.Fatalf("expected ErrPeerFlood with positive cooldown, got kind=%v wait=%v", kind, wait)
	}

	kind2, _ := ClassifyError(errors.New("phone.requestCall: rpc error code 400: PEER_FLOOD"))
	if kind2 != ErrPeerFlood {
		t.Fatalf("expected ErrPeerFlood for wrapped PEER_FLOOD string, got %v", kind2)
	}

	kind3, _ := ClassifyError(tgerr.New(403, "USER_PRIVACY_RESTRICTED"))
	if kind3 != ErrPrivacyRestricted {
		t.Fatalf("expected ErrPrivacyRestricted, got %v", kind3)
	}

	kind4, _ := ClassifyError(tgerr.New(401, "AUTH_KEY_UNREGISTERED"))
	if kind4 != ErrAccountDead {
		t.Fatalf("expected ErrAccountDead, got %v", kind4)
	}

	kind5, _ := ClassifyError(tgerr.New(400, "INPUT_REQUEST_TOO_LONG"))
	if kind5 != ErrChunkTooLarge {
		t.Fatalf("expected ErrChunkTooLarge, got %v", kind5)
	}
}
