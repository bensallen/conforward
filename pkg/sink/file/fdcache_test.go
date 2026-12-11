package file

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestFDCache(t *testing.T) {
	dir := t.TempDir()
	opens := 0
	open := func(p string) (*os.File, error) {
		opens++
		return os.Create(filepath.Join(dir, p))
	}
	c := newFDCache(2)
	a, _ := c.acquire("a", open)
	b, _ := c.acquire("b", open)
	c.release(b)
	// a is in use, so opening c evicts b, not a.
	x, _ := c.acquire("c", open)
	c.release(x)
	if c.len() != 2 {
		t.Fatalf("len = %d", c.len())
	}
	if _, ok := c.m["b"]; ok {
		t.Fatal("b should be evicted")
	}
	a2, _ := c.acquire("a", open)
	if a2 != a || opens != 3 {
		t.Fatalf("reacquire reopened: opens %d", opens)
	}
	c.release(a2)
	c.release(a)
	// Everything in use: the cache grows past max rather than close a file
	// being written.
	p, _ := c.acquire("p", open)
	q, _ := c.acquire("q", open)
	r, _ := c.acquire("r", open)
	if c.len() != 3 {
		t.Fatalf("len = %d", c.len())
	}
	c.release(p)
	c.release(q)
	c.release(r)
	c.forget("q")
	c.forget("nope")
	if _, ok := c.m["q"]; ok {
		t.Fatal("forget")
	}
	if _, err := c.acquire("e", func(string) (*os.File, error) { return nil, errors.New("boom") }); err == nil {
		t.Fatal("open error")
	}
	c.closeAll()
	if c.len() != 0 {
		t.Fatal("closeAll")
	}
}
