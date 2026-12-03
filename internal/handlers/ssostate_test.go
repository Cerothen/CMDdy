package handlers

import "testing"

func TestPutSSOStateReturnsRandomState(t *testing.T) {
	a, ok1 := putSSOState(&ssoPending{})
	b, ok2 := putSSOState(&ssoPending{})
	if !ok1 || !ok2 || a == "" || a == b {
		t.Fatalf("states %q/%v %q/%v", a, ok1, b, ok2)
	}
	ssoStates.Lock()
	delete(ssoStates.m, a)
	delete(ssoStates.m, b)
	ssoStates.Unlock()
}
