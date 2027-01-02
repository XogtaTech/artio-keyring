package reveal

import (
	"context"
	"log/slog"
	"strings"
	"time"
)

// Outcomes on an audit line.
const (
	OutcomeAllowed = "allowed"
	OutcomeRefused = "refused"
	OutcomeFailed  = "failed"
)

// Event is one reveal request, allowed or not. It carries counts and names,
// never a token, a subject or a value.
type Event struct {
	Time time.Time
	// Op is the route: OpDetokenize, OpDecrypt, OpExport or OpCheck.
	Op        string
	Outcome   string
	Reason    string
	Principal string
	Issuer    string
	Purpose   string
	Column    string
	Class     string
	Grant     string
	Job       string
	RunID     string
	QueryID   string
	RequestID string
	Requested int
	Distinct  int
	Returned  int
	Status    int
	Duration  time.Duration
	Remote    string
	// Recipient is the fingerprint ("sha256:" and hex) of the key an export
	// was sealed to, which the grant names. RecipientLabel is the caller's
	// recipient_name: a label, which no decision uses.
	Recipient      string
	RecipientLabel string
	// Repeat says that the grant had been charged for this very request
	// before, whose answer its client did not get.
	Repeat bool
}

// maxAuditString bounds every string on an audit line. The routes refuse
// longer caller strings before they get here; this is the backstop.
const maxAuditString = 256

func clip(s string) string {
	if len(s) <= maxAuditString {
		return s
	}
	return strings.ToValidUTF8(s[:maxAuditString], "") + "...(truncated)"
}

// Record writes the event as one structured line with msg "reveal": the line
// an auditor filters on. Refusals and failures are warnings.
func Record(ctx context.Context, log *slog.Logger, ev Event) {
	level := slog.LevelInfo
	if ev.Outcome != OutcomeAllowed {
		level = slog.LevelWarn
	}
	log.LogAttrs(ctx, level, "reveal",
		slog.String("op", clip(ev.Op)),
		slog.String("outcome", clip(ev.Outcome)),
		slog.String("reason", clip(ev.Reason)),
		slog.String("principal", clip(ev.Principal)),
		slog.String("issuer", clip(ev.Issuer)),
		slog.String("purpose", clip(ev.Purpose)),
		slog.String("column", clip(ev.Column)),
		slog.String("class", clip(ev.Class)),
		slog.String("grant", clip(ev.Grant)),
		slog.String("job", clip(ev.Job)),
		slog.String("run_id", clip(ev.RunID)),
		slog.String("query_id", clip(ev.QueryID)),
		slog.String("request_id", clip(ev.RequestID)),
		slog.Int("requested", ev.Requested),
		slog.Int("distinct", ev.Distinct),
		slog.Int("returned", ev.Returned),
		slog.Int("status", ev.Status),
		slog.Duration("duration", ev.Duration),
		slog.String("remote", clip(ev.Remote)),
		slog.String("recipient", clip(ev.Recipient)),
		slog.String("recipient_label", clip(ev.RecipientLabel)),
		slog.Bool("repeat", ev.Repeat))
}
