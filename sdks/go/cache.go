package elyvienne

import (
	"container/list"
	"sync"
	"time"
)

type cacheEntry struct {
	key       string
	dek       []byte
	expiresAt time.Time
}

// dekCache is a thread-safe bounded LRU + TTL cache that zeroizes DEK bytes on eviction or clear.
type dekCache struct {
	mu       sync.Mutex
	ttl      time.Duration
	capacity int
	entries  map[string]*list.Element
	lru      *list.List
}

func newDEKCache(capacity int, ttl time.Duration) *dekCache {
	if capacity <= 0 {
		capacity = 1024
	}
	return &dekCache{
		ttl:      ttl,
		capacity: capacity,
		entries:  make(map[string]*list.Element),
		lru:      list.New(),
	}
}

func (c *dekCache) get(key string) []byte {
	if c.ttl <= 0 {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()

	elem, ok := c.entries[key]
	if !ok {
		return nil
	}
	entry := elem.Value.(*cacheEntry)
	if !time.Now().Before(entry.expiresAt) {
		clearBytes(entry.dek)
		c.lru.Remove(elem)
		delete(c.entries, key)
		return nil
	}
	c.lru.MoveToFront(elem)
	cp := make([]byte, len(entry.dek))
	copy(cp, entry.dek)
	return cp
}

func (c *dekCache) put(key string, dek []byte, coreExpiresAt time.Time) {
	if c.ttl <= 0 {
		return
	}
	effective := time.Now().Add(c.ttl)
	if coreExpiresAt.Before(effective) {
		effective = coreExpiresAt
	}
	if !time.Now().Before(effective) {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.entries[key]; ok {
		entry := existing.Value.(*cacheEntry)
		clearBytes(entry.dek)
		c.lru.Remove(existing)
		delete(c.entries, key)
	}

	for c.lru.Len() >= c.capacity {
		oldest := c.lru.Back()
		if oldest == nil {
			break
		}
		oldEntry := oldest.Value.(*cacheEntry)
		clearBytes(oldEntry.dek)
		c.lru.Remove(oldest)
		delete(c.entries, oldEntry.key)
	}

	dekCopy := make([]byte, len(dek))
	copy(dekCopy, dek)
	elem := c.lru.PushFront(&cacheEntry{key: key, dek: dekCopy, expiresAt: effective})
	c.entries[key] = elem
}

func (c *dekCache) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for elem := c.lru.Front(); elem != nil; elem = elem.Next() {
		entry := elem.Value.(*cacheEntry)
		clearBytes(entry.dek)
	}
	c.entries = make(map[string]*list.Element)
	c.lru.Init()
}
