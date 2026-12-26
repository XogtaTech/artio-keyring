package api

import (
	"strings"
	"testing"
	"time"

	"github.com/xogtatech/artio-keyring/keyvault/pgstore"
)

// The answer to an erasure has both dates once there are any. Without one it says that there is
// none, and never that it is done.
func TestAnErasureSaysSinceWhenTheKeyIsGone(t *testing.T) {
	at := time.Date(2026, 2, 3, 4, 5, 6, 0, time.UTC)
	for name, c := range map[string]struct {
		att   pgstore.Attestation
		f     func(*pgstore.Attestation) map[string]any
		state string
		at    any
		says  string
	}{
		"live store, no date":               {pgstore.Attestation{}, liveStoreJSON, "pending", nil, "There is no such date yet"},
		"live store":                        {pgstore.Attestation{LiveStoreGoneAt: &at}, liveStoreJSON, "gone", "2026-02-03T04:05:06Z", "was proved to be gone"},
		"dumps, no date":                    {pgstore.Attestation{DumpsRecorded: true}, dumpsJSON, "pending", nil, "There is no date yet"},
		"dumps":                             {pgstore.Attestation{DumpsRecorded: true, DumpsGoneAt: &at}, dumpsJSON, "gone", "2026-02-03T04:05:06Z", "Copies that others made are not covered"},
		"dumps that nobody records":         {pgstore.Attestation{LiveStoreGoneAt: &at}, dumpsJSON, "unknown", nil, "no record of dumps"},
		"live store, unread":                {pgstore.Attestation{LiveStoreUnread: true}, liveStoreJSON, "unknown", nil, "The erasure is done and recorded"},
		"dumps, unread":                     {pgstore.Attestation{DumpsUnread: true, DumpsRecorded: true}, dumpsJSON, "unknown", nil, "The erasure is done and recorded"},
		"dumps, places unread":              {pgstore.Attestation{DumpsRecorded: true, WaitForUnread: true}, dumpsJSON, "pending", nil, "could not be read"},
		"dumps, one place is away":          {pgstore.Attestation{DumpsRecorded: true, DumpsWaitFor: []string{"0a"}}, dumpsJSON, "pending", nil, "each place under waits_for"},
		"dumps, on somebody's word":         {pgstore.Attestation{DumpsRecorded: true, DumpsGoneAt: &at, DumpsWord: []byte(`[{"id": 1}]`)}, dumpsJSON, "gone", "2026-02-03T04:05:06Z", "only an operator said"},
		"dumps, not recorded on whose word": {pgstore.Attestation{DumpsRecorded: true, DumpsGoneAt: &at, DumpsWord: []byte(`[]`), DumpsWordUnknown: true}, dumpsJSON, "gone", "2026-02-03T04:05:06Z", "is not recorded"},
	} {
		got := c.f(&c.att)
		if got["state"] != c.state || got["gone_at"] != c.at || !strings.Contains(got["note"].(string), c.says) {
			t.Errorf("%s: %v", name, got)
		}
		if relies := strings.Contains(got["note"].(string), "only an operator said"); relies != (len(c.att.DumpsWord) > 2) {
			t.Errorf("%s: says that it relies on somebody's word: %v", name, relies)
		}
		if waits, ok := got["waits_for"].([]string); ok && strings.Contains(got["note"].(string), "waits_for") != (len(waits) > 0) || ok && len(waits) != len(c.att.DumpsWaitFor) {
			t.Errorf("%s: waits for %v, and says %v", name, waits, got["note"])
		}
		if note := got["note"].(string); got["state"] == "gone" && !strings.Contains(note, "free blocks") {
			t.Errorf("%s: it does not say that a disk's free blocks are not covered: %s", name, note)
		}
		if c.att.DumpsWordUnknown && got["operators_word"] != nil {
			t.Errorf("%s: %v reads as if nobody's word was needed", name, got["operators_word"])
		}
	}
}
