package session

import (
	"sync"
	"testing"
	"time"
)

// A waiter that comes while a wakeup is still pending for another gets a
// channel of its own, and the next signal wakes it.
func TestNotifyPendingToken(t *testing.T) {
	s := &Session{done: make(chan struct{})}
	n := newNotify()
	s.mu.Lock()
	old := n.ch
	n.ch <- struct{}{} // a token sent to a waiter that hasn't taken it yet
	n.waiters = 1
	woke := make(chan struct{})
	go func() {
		s.mu.Lock()
		n.wait(s, time.Time{})
		s.mu.Unlock()
		close(woke)
	}()
	for n.waiters != 2 {
		s.mu.Unlock()
		time.Sleep(time.Millisecond)
		s.mu.Lock()
	}
	// The pending waiter still finds its token, then a closed channel.
	<-old
	select {
	case _, open := <-old:
		if open {
			t.Fatal("a second token on the pending waiter's channel")
		}
	default:
		t.Fatal("the pending waiter's channel stayed open")
	}
	if n.ch == old {
		t.Fatal("the new waiter shares the pending waiter's channel")
	}
	n.waiters-- // the first waiter leaves
	n.signal()
	s.mu.Unlock()
	select {
	case <-woke:
	case <-time.After(5 * time.Second):
		t.Fatal("the second waiter missed its signal")
	}
}

// Many waiters on a predicate, under one signaller, all see it come true.
func TestNotifyManyWaiters(t *testing.T) {
	s := &Session{done: make(chan struct{})}
	n := newNotify()
	count := 0
	const waiters, target = 8, 2000
	var wg sync.WaitGroup
	for i := range waiters {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s.mu.Lock()
			defer s.mu.Unlock()
			for want := i; want < target; want += waiters {
				for count < want {
					n.wait(s, time.Time{})
				}
			}
		}()
	}
	go func() {
		for range target {
			s.mu.Lock()
			count++
			n.signal()
			s.mu.Unlock()
		}
	}()
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("a waiter missed a signal")
	}
}
