package persistence

import "time"

// LastUsedGranularity bounds last_used_at staleness: a successful
// verification refreshes the stored timestamp at most once per hour
// per key, and the async tracker flushes within its configured
// interval (default 5s). So last_used_at is accurate to within
// roughly one hour plus one flush interval, and never ahead of the
// last successful verification.
const LastUsedGranularity = time.Hour

// ShouldUpdateLastUsed checks if the last_used_at timestamp needs to
// be updated: true when unset or older than LastUsedGranularity.
func ShouldUpdateLastUsed(lastUsedAt *time.Time, now time.Time) bool {
	if lastUsedAt == nil {
		return true
	}
	return now.UTC().Sub(lastUsedAt.UTC()) >= LastUsedGranularity
}

// reviewed - @aeneasr - 2026-03-26
