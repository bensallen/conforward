package file

import (
	"container/list"
	"os"
	"sync"
)

// fdCache keeps up to max files open, closing the least recently used
// ones that are not in use. Each path is used by one console.
type fdCache struct {
	max int

	mu  sync.Mutex
	lru list.List // *fdEntry; front is most recent
	m   map[string]*fdEntry
}

type fdEntry struct {
	path string
	f    *os.File
	refs int
	el   *list.Element
}

func newFDCache(max int) *fdCache {
	return &fdCache{max: max, m: map[string]*fdEntry{}}
}

// acquire returns the open file for path, opening it with open if needed.
// Call release when done.
func (c *fdCache) acquire(path string, open func(string) (*os.File, error)) (*fdEntry, error) {
	c.mu.Lock()
	if e, ok := c.m[path]; ok {
		e.refs++
		c.lru.MoveToFront(e.el)
		c.mu.Unlock()
		return e, nil
	}
	c.mu.Unlock()
	f, err := open(path)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := &fdEntry{path: path, f: f, refs: 1}
	e.el = c.lru.PushFront(e)
	c.m[path] = e
	for el := c.lru.Back(); el != nil && len(c.m) > c.max; {
		prev := el.Prev()
		if v := el.Value.(*fdEntry); v.refs == 0 {
			c.removeLocked(v)
		}
		el = prev
	}
	return e, nil
}

func (c *fdCache) release(e *fdEntry) {
	c.mu.Lock()
	e.refs--
	c.mu.Unlock()
}

// forget closes path if it is open.
func (c *fdCache) forget(path string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if e, ok := c.m[path]; ok {
		c.removeLocked(e)
	}
}

func (c *fdCache) removeLocked(e *fdEntry) {
	_ = e.f.Close()
	c.lru.Remove(e.el)
	delete(c.m, e.path)
}

func (c *fdCache) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.m)
}

func (c *fdCache) closeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, e := range c.m {
		c.removeLocked(e)
	}
}
