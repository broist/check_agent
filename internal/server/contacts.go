package server

import (
	"sync"
	"time"
)

// contactTracker remembers when each agent last delivered an authenticated
// report, independently of whether the report could be stored. The offline
// rule uses it so that a temporarily busy database is not mistaken for every
// agent going offline at once.
type contactTracker struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (c *contactTracker) mark(agentID string, at time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
	}
	if at.After(c.seen[agentID]) {
		c.seen[agentID] = at
	}
}

func (c *contactTracker) snapshot() map[string]time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	result := make(map[string]time.Time, len(c.seen))
	for id, at := range c.seen {
		result[id] = at
	}
	return result
}
