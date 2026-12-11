package main

import "testing"

func TestRegistry_CapsWorkersPerUser(t *testing.T) {
	r := newWorkerRegistry()
	for i := 0; i < maxWorkersPerUser; i++ {
		if !r.reserve("alice") {
			t.Fatalf("slot %d refused below the limit", i)
		}
	}
	if r.reserve("alice") {
		t.Fatal("a worker past the per-user limit must be refused")
	}
	if !r.reserve("bob") {
		t.Fatal("one user's workers must not count against another")
	}
	r.release("alice")
	if !r.reserve("alice") {
		t.Fatal("a released slot must be reusable")
	}
}
