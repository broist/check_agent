package server

import (
	"sync"
	"time"
)

// contactTracker remembers when each agent last delivered an authenticated
// report, independently of whether the report could be stored, and the
// address it came from. The offline rule uses the time so that a temporarily
// busy database is not mistaken for every agent going offline at once; the
// address helps match the agent to its Lightsail instance.
type contactTracker struct {
	mu   sync.Mutex
	seen map[string]time.Time
	ips  map[string]string
}

func (c *contactTracker) mark(agentID string, at time.Time, ip string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.seen == nil {
		c.seen = make(map[string]time.Time)
		c.ips = make(map[string]string)
	}
	if at.After(c.seen[agentID]) {
		c.seen[agentID] = at
	}
	if ip != "" {
		c.ips[agentID] = ip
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

func (c *contactTracker) ip(agentID string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.ips[agentID]
}
