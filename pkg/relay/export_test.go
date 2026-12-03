package relay

import "time"

// ReportEvery sets how often a relay started after it reports its load.
func ReportEvery(d time.Duration) { reportEvery.Store(int64(d)) }
