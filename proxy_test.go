package main

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

type fakeProxyAssignmentProvider struct {
	assignedByID map[string]bool
	err          error
}

func (f fakeProxyAssignmentProvider) assigned(candidates []schedulerAuthCandidate) (map[string]bool, error) {
	if f.err != nil {
		return nil, f.err
	}
	out := make(map[string]bool, len(candidates))
	for _, candidate := range candidates {
		out[candidate.ID] = f.assignedByID[candidate.ID]
	}
	return out, nil
}

func TestProxyRequiredFiltersCandidatesAndKeepsBindings(t *testing.T) {
	restore := setProxyAssignmentProviderForTest(fakeProxyAssignmentProvider{
		assignedByID: map[string]bool{"with-proxy.json": true, "without-proxy.json": false},
	})
	defer restore()

	mustConfigure(t, `
bindings:
  - "sk-a=*.json"
unbound: deny
proxy_required: true
`)
	resp, err := pickResult(t, schedulerPickRequest{
		Options: schedulerPickOptions{Headers: map[string][]string{"Authorization": {"Bearer sk-a"}}},
		Candidates: []schedulerAuthCandidate{
			{ID: "without-proxy.json", Priority: 100},
			{ID: "with-proxy.json", Priority: 1},
		},
	})
	if err != nil || !resp.Handled || resp.AuthID != "with-proxy.json" {
		t.Fatalf("proxy_required selected %+v err=%+v, want with-proxy.json", resp, err)
	}
}

func TestProxyRequiredFailsWhenNoAssignedCandidateRemains(t *testing.T) {
	restore := setProxyAssignmentProviderForTest(fakeProxyAssignmentProvider{
		assignedByID: map[string]bool{"without-proxy.json": false},
	})
	defer restore()

	mustConfigure(t, `
bindings: ["sk-a=*.json"]
unbound: deny
proxy_required: true
`)
	_, err := pickResult(t, schedulerPickRequest{
		Options:    schedulerPickOptions{Headers: map[string][]string{"X-Api-Key": {"sk-a"}}},
		Candidates: []schedulerAuthCandidate{{ID: "without-proxy.json"}},
	})
	if err == nil || err.Code != "auth_not_bound" {
		t.Fatalf("want auth_not_bound, got %+v", err)
	}
}

func TestProxyRequiredCreatesSharedDynamicPoolForUnboundKeys(t *testing.T) {
	restore := setProxyAssignmentProviderForTest(fakeProxyAssignmentProvider{
		assignedByID: map[string]bool{"with-proxy.json": true, "without-proxy.json": false},
	})
	defer restore()

	mustConfigure(t, `
bindings: []
unbound: passthrough
proxy_required: true
`)
	resp, err := pickResult(t, schedulerPickRequest{
		Options: schedulerPickOptions{Headers: map[string][]string{"Authorization": {"Bearer sk-new"}}},
		Candidates: []schedulerAuthCandidate{
			{ID: "without-proxy.json"},
			{ID: "with-proxy.json"},
		},
	})
	if err != nil || !resp.Handled || resp.AuthID != "with-proxy.json" {
		t.Fatalf("dynamic proxy pool selected %+v err=%+v, want with-proxy.json", resp, err)
	}
}

func TestProxyRequiredWithExplicitBindingsRejectsMissingHeaderKey(t *testing.T) {
	restore := setProxyAssignmentProviderForTest(fakeProxyAssignmentProvider{
		assignedByID: map[string]bool{"with-proxy.json": true},
	})
	defer restore()

	mustConfigure(t, `
bindings: ["sk-a=*.json"]
unbound: passthrough
proxy_required: true
`)
	_, err := pickResult(t, schedulerPickRequest{
		Candidates: []schedulerAuthCandidate{{ID: "with-proxy.json"}},
	})
	if err == nil || err.Code != "key_not_visible" {
		t.Fatalf("want key_not_visible, got %+v", err)
	}
}

func TestProxyRequiredFailsClosedWhenHostCannotInspectAssignments(t *testing.T) {
	restore := setProxyAssignmentProviderForTest(fakeProxyAssignmentProvider{err: fmt.Errorf("host callback unavailable")})
	defer restore()

	mustConfigure(t, `
bindings: []
unbound: passthrough
proxy_required: true
`)
	_, err := pickResult(t, schedulerPickRequest{
		Options:    schedulerPickOptions{Headers: map[string][]string{"Authorization": {"Bearer sk-a"}}},
		Candidates: []schedulerAuthCandidate{{ID: "account.json"}},
	})
	if err == nil || err.Code != "proxy_state_unavailable" {
		t.Fatalf("want proxy_state_unavailable, got %+v", err)
	}
}

func TestProxyAssignmentMetadataAvoidsHostLookup(t *testing.T) {
	provider := &callbackProxyAssignmentProvider{
		cache: make(map[string]proxyCacheEntry),
		call: func(method string, payload any) (json.RawMessage, error) {
			t.Fatalf("unexpected host callback %s %v", method, payload)
			return nil, nil
		},
	}
	assigned, err := provider.assigned([]schedulerAuthCandidate{{
		ID:       "runtime",
		Metadata: map[string]any{"proxy_assigned": true},
	}})
	if err != nil || !assigned["runtime"] {
		t.Fatalf("metadata proxy assignment = %#v err=%v, want true", assigned, err)
	}
}

func TestCallbackProxyAssignmentProviderReadsHostAuthJSON(t *testing.T) {
	var calls []string
	provider := &callbackProxyAssignmentProvider{
		cache: make(map[string]proxyCacheEntry),
		call: func(method string, payload any) (json.RawMessage, error) {
			calls = append(calls, fmt.Sprintf("%s:%v", method, payload))
			switch method {
			case hostAuthListMethod:
				return json.RawMessage(`{"files":[{"id":"team-a.json","auth_index":"idx-a","name":"team-a.json","size":128,"modtime":"2026-01-01T00:00:00Z"},{"id":"team-b.json","auth_index":"idx-b","name":"team-b.json","size":128,"modtime":"2026-01-01T00:00:00Z"}]}`), nil
			case hostAuthGetMethod:
				request, ok := payload.(map[string]string)
				if !ok || (request["auth_index"] != "idx-a" && request["auth_index"] != "idx-b") {
					return nil, fmt.Errorf("unexpected host.auth.get payload %#v", payload)
				}
				if request["auth_index"] == "idx-a" {
					return json.RawMessage(`{"auth_index":"idx-a","json":{"proxy_url":"socks5://proxy-a:1080"}}`), nil
				}
				return json.RawMessage(`{"auth_index":"idx-b","json":{"proxy_url":"direct"}}`), nil
			default:
				return nil, fmt.Errorf("unexpected host callback %s", method)
			}
		},
	}
	assigned, err := provider.assigned([]schedulerAuthCandidate{
		{ID: "team-a.json"},
		{ID: "team-b.json"},
	})
	if err != nil {
		t.Fatalf("assigned returned error: %v", err)
	}
	if !assigned["team-a.json"] || assigned["team-b.json"] {
		t.Fatalf("assigned = %#v, want only team-a.json", assigned)
	}
	if len(calls) != 3 || calls[0] != hostAuthListMethod+":map[]" || calls[1] != hostAuthGetMethod+":map[auth_index:idx-a]" {
		t.Fatalf("host callbacks = %#v, want list then get for idx-a", calls)
	}

	// The file fingerprint is cached, so a second pick does not reread the
	// credential JSON while the auth file is unchanged.
	assigned, err = provider.assigned([]schedulerAuthCandidate{{ID: "team-a.json"}})
	if err != nil || !assigned["team-a.json"] {
		t.Fatalf("cached assignment = %#v err=%v, want team-a.json assigned", assigned, err)
	}
	if len(calls) != 4 || calls[3] != hostAuthListMethod+":map[]" {
		t.Fatalf("host callbacks after cache hit = %#v, want only a fresh list", calls)
	}
}

func TestCallbackProxyAssignmentProviderUsesUpdatedFingerprint(t *testing.T) {
	modTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	listCalls := 0
	provider := &callbackProxyAssignmentProvider{
		cache: make(map[string]proxyCacheEntry),
		call: func(method string, payload any) (json.RawMessage, error) {
			switch method {
			case hostAuthListMethod:
				listCalls++
				return json.RawMessage(fmt.Sprintf(`{"files":[{"id":"team-a.json","auth_index":"idx-a","name":"team-a.json","size":%d,"modtime":%q}]}`, 128+listCalls, modTime.Add(time.Duration(listCalls)*time.Second).Format(time.RFC3339))), nil
			case hostAuthGetMethod:
				return json.RawMessage(`{"auth_index":"idx-a","json":{"proxy_url":"http://proxy-a:8080"}}`), nil
			default:
				return nil, fmt.Errorf("unexpected host callback %s", method)
			}
		},
	}
	for i := 0; i < 2; i++ {
		assigned, err := provider.assigned([]schedulerAuthCandidate{{ID: "team-a.json"}})
		if err != nil || !assigned["team-a.json"] {
			t.Fatalf("assignment %d = %#v err=%v, want assigned", i, assigned, err)
		}
	}
	if listCalls != 2 {
		t.Fatalf("host.auth.list calls = %d, want 2 after fingerprint change", listCalls)
	}
}

func TestHasAssignedProxyTreatsDirectAndNoneAsNoProxy(t *testing.T) {
	for raw, want := range map[string]bool{
		"":                 false,
		" direct ":         false,
		"none":             false,
		"socks5://proxy:1": true,
	} {
		if got := hasAssignedProxy(raw); got != want {
			t.Fatalf("hasAssignedProxy(%q) = %v, want %v", raw, got, want)
		}
	}
}
