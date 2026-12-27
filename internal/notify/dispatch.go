package notify

import (
	"context"
	"time"
)

type Queue interface {
	ClaimNotification(context.Context, Target) (Delivery, error)
	FinishNotification(context.Context, string, Result) error
}

// Dispatch runs once per poll. A database or shutdown interruption leaves a
// leased attempt for bounded recovery. No transaction spans the HTTP request.
func Dispatch(parent context.Context, q Queue, target Target, n Notifier) error {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	d, err := q.ClaimNotification(ctx, target)
	if err != nil || d.ID == "" {
		return err
	}
	result := n.Send(ctx, d.Message)
	return q.FinishNotification(ctx, d.ID, result)
}
