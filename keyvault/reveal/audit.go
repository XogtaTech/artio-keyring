package reveal

import (
	"context"
	"log/slog"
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
	// Recipient is the name an export was sealed to.
	Recipient string
}

// Record writes the event as one structured line with msg "reveal": the line
// an auditor filters on. Refusals and failures are warnings.
func Record(ctx context.Context, log *slog.Logger, ev Event) {
	level := slog.LevelInfo
	if ev.Outcome != OutcomeAllowed {
		level = slog.LevelWarn
	}
	log.LogAttrs(ctx, level, "reveal",
		slog.String("op", ev.Op),
		slog.String("outcome", ev.Outcome),
		slog.String("reason", ev.Reason),
		slog.String("principal", ev.Principal),
		slog.String("issuer", ev.Issuer),
		slog.String("purpose", ev.Purpose),
		slog.String("column", ev.Column),
		slog.String("class", ev.Class),
		slog.String("grant", ev.Grant),
		slog.String("job", ev.Job),
		slog.String("run_id", ev.RunID),
		slog.String("query_id", ev.QueryID),
		slog.String("request_id", ev.RequestID),
		slog.Int("requested", ev.Requested),
		slog.Int("distinct", ev.Distinct),
		slog.Int("returned", ev.Returned),
		slog.Int("status", ev.Status),
		slog.Duration("duration", ev.Duration),
		slog.String("remote", ev.Remote),
		slog.String("recipient", ev.Recipient))
}
