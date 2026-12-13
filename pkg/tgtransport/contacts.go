package tgtransport

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/gotd/td/tg"

	"tgcalltunnel/pkg/tgsession"
)

// ContactSyncResult describes the outcome of adding one peer to an account's Telegram contacts.
type ContactSyncResult struct {
	SelfUserID     int64  `json:"self_user_id"`
	TargetUserID   int64  `json:"target_user_id"`
	TargetLabel    string `json:"target_label"`
	Added          bool   `json:"added"`
	AlreadyContact bool   `json:"already_contact"`
	Mutual         bool   `json:"mutual"`
	DialogOpened   bool   `json:"dialog_opened"`
	Error          string `json:"error,omitempty"`
}

func peerDisplayLabel(peer tgsession.ServerPeer) string {
	if u := strings.TrimPrefix(strings.TrimSpace(peer.Username), "@"); u != "" {
		return "@" + u
	}
	if peer.Phone != "" {
		return "+" + strings.TrimPrefix(strings.TrimSpace(peer.Phone), "+")
	}
	if peer.Name != "" {
		return peer.Name
	}
	return fmt.Sprintf("id:%d", peer.UserID)
}

func peerFirstName(peer tgsession.ServerPeer) string {
	if n := strings.TrimSpace(strings.TrimPrefix(peer.Name, "@")); n != "" {
		return n
	}
	if u := strings.TrimPrefix(strings.TrimSpace(peer.Username), "@"); u != "" {
		return u
	}
	if peer.UserID != 0 {
		return fmt.Sprintf("Peer%d", peer.UserID%100000)
	}
	return "TGPeer"
}

// ResolvePeerUserFull finds the full *tg.User (including AccessHash, Contact, MutualContact)
// via username, phone import, existing contacts, or recent dialogs.
func ResolvePeerUserFull(ctx context.Context, api *tg.Client, peer tgsession.ServerPeer) (*tg.User, error) {
	var lastErr error

	// 1. Try @username lookup
	if uname := strings.TrimPrefix(strings.TrimSpace(peer.Username), "@"); uname != "" {
		res, err := api.ContactsResolveUsername(ctx, &tg.ContactsResolveUsernameRequest{
			Username: uname,
		})
		if err != nil {
			kind, _ := ClassifyError(err)
			if kind == ErrFloodWait || kind == ErrAccountDead {
				return nil, fmt.Errorf("resolve @%s: %w", uname, err)
			}
			lastErr = fmt.Errorf("resolve @%s: %w", uname, err)
		} else {
			for _, uClass := range res.Users {
				if u, ok := uClass.(*tg.User); ok && (peer.UserID == 0 || u.ID == peer.UserID) {
					return u, nil
				}
			}
		}
	}

	// 2. Try phone import (this also adds the phone contact immediately when privacy allows!)
	if rawPhone := strings.TrimSpace(peer.Phone); rawPhone != "" {
		phoneNorm := "+" + strings.TrimPrefix(rawPhone, "+")
		var rnd [8]byte
		_, _ = rand.Read(rnd[:])
		imp, err := api.ContactsImportContacts(ctx, []tg.InputPhoneContact{
			{
				ClientID:  int64(binary.LittleEndian.Uint64(rnd[:])),
				Phone:     phoneNorm,
				FirstName: peerFirstName(peer),
				LastName:  "TG",
			},
		})
		if err != nil {
			kind, _ := ClassifyError(err)
			if kind == ErrFloodWait || kind == ErrAccountDead {
				return nil, fmt.Errorf("import phone %s: %w", phoneNorm, err)
			}
			if lastErr == nil {
				lastErr = fmt.Errorf("import phone: %w", err)
			}
		} else {
			for _, uClass := range imp.Users {
				if u, ok := uClass.(*tg.User); ok && (peer.UserID == 0 || u.ID == peer.UserID) {
					return u, nil
				}
			}
		}
	}

	// 3. Scan existing contacts by user_id
	if peer.UserID != 0 {
		if contactsRes, err := api.ContactsGetContacts(ctx, 0); err == nil {
			if cList, ok := contactsRes.(*tg.ContactsContacts); ok {
				for _, uClass := range cList.Users {
					if u, ok := uClass.(*tg.User); ok && u.ID == peer.UserID && u.AccessHash != 0 {
						return u, nil
					}
				}
			}
		}
	}

	// 4. Scan recent dialogs by user_id
	if peer.UserID != 0 {
		dlgs, err := api.MessagesGetDialogs(ctx, &tg.MessagesGetDialogsRequest{
			OffsetPeer: &tg.InputPeerEmpty{},
			Limit:      100,
		})
		if err == nil {
			var users []tg.UserClass
			switch d := dlgs.(type) {
			case *tg.MessagesDialogs:
				users = d.Users
			case *tg.MessagesDialogsSlice:
				users = d.Users
			}
			for _, uClass := range users {
				if u, ok := uClass.(*tg.User); ok && u.ID == peer.UserID && u.AccessHash != 0 {
					return u, nil
				}
			}
		}
	}

	if lastErr != nil {
		return nil, fmt.Errorf("cannot locate user %s: %w", peerDisplayLabel(peer), lastErr)
	}
	return nil, fmt.Errorf("cannot locate user %s (set @username or phone number)", peerDisplayLabel(peer))
}

// EnsurePeerContact adds peer to the authenticated account's Telegram contacts (and shares phone exception).
// When openDialogIfEmpty is true (used by clean server accounts towards client accounts), if no prior chat
// history exists it sends a single silent greeting message so Telegram recognizes an established mutual dialog,
// which lifts PEER_FLOOD restrictions on subsequent calls from the client side.
func EnsurePeerContact(
	ctx context.Context,
	api *tg.Client,
	selfUserID int64,
	peer tgsession.ServerPeer,
	openDialogIfEmpty bool,
) ContactSyncResult {
	res := ContactSyncResult{
		SelfUserID:   selfUserID,
		TargetUserID: peer.UserID,
		TargetLabel:  peerDisplayLabel(peer),
	}
	if selfUserID != 0 && peer.UserID == selfUserID {
		res.AlreadyContact = true
		return res
	}

	u, err := ResolvePeerUserFull(ctx, api, peer)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	res.TargetUserID = u.ID
	if u.Username != "" {
		res.TargetLabel = "@" + u.Username
	}
	res.Mutual = u.MutualContact

	if selfUserID != 0 && u.ID == selfUserID {
		res.AlreadyContact = true
		return res
	}

	inputUser := &tg.InputUser{
		UserID:     u.ID,
		AccessHash: u.AccessHash,
	}

	if u.Contact {
		res.AlreadyContact = true
	} else {
		firstName := strings.TrimSpace(u.FirstName)
		if firstName == "" {
			firstName = peerFirstName(peer)
		}
		lastName := strings.TrimSpace(u.LastName)
		phoneNorm := ""
		if p := strings.TrimSpace(peer.Phone); p != "" {
			phoneNorm = "+" + strings.TrimPrefix(p, "+")
		} else if p := strings.TrimSpace(u.Phone); p != "" {
			phoneNorm = "+" + strings.TrimPrefix(p, "+")
		}

		_, err = api.ContactsAddContact(ctx, &tg.ContactsAddContactRequest{
			AddPhonePrivacyException: true,
			ID:                       inputUser,
			FirstName:                firstName,
			LastName:                 lastName,
			Phone:                    phoneNorm,
		})
		if err != nil {
			res.Error = fmt.Sprintf("contacts.addContact: %v", err)
			return res
		}
		res.Added = true
	}

	// Best-effort: if server side is initiating contact with a client that may have PEER_FLOOD,
	// ensure an existing dialog exists by sending 1 silent message if history is completely empty.
	if openDialogIfEmpty {
		inPeer := &tg.InputPeerUser{
			UserID:     u.ID,
			AccessHash: u.AccessHash,
		}
		hist, herr := api.MessagesGetHistory(ctx, &tg.MessagesGetHistoryRequest{
			Peer:  inPeer,
			Limit: 1,
		})
		hasMessages := false
		if herr == nil {
			switch h := hist.(type) {
			case *tg.MessagesMessages:
				hasMessages = len(h.Messages) > 0
			case *tg.MessagesMessagesSlice:
				hasMessages = len(h.Messages) > 0
			case *tg.MessagesChannelMessages:
				hasMessages = len(h.Messages) > 0
			}
		}
		if herr == nil && !hasMessages {
			var rnd [8]byte
			_, _ = rand.Read(rnd[:])
			rndID := int64(binary.LittleEndian.Uint64(rnd[:]))
			if _, serr := api.MessagesSendMessage(ctx, &tg.MessagesSendMessageRequest{
				Silent:   true,
				Peer:     inPeer,
				Message:  ".",
				RandomID: rndID,
			}); serr == nil {
				res.DialogOpened = true
			}
		}
	}

	return res
}
