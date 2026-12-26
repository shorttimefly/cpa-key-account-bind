package main

import (
	"encoding/json"
	"fmt"
)

const pluginName = "key-account-bind"

// pluginVersion is overridden at release time via -ldflags -X main.pluginVersion=...
var pluginVersion = "0.4.0"

// handleConfigure implements plugin.register / plugin.reconfigure.
func handleConfigure(req []byte) []byte {
	var lr lifecycleRequest
	if len(req) > 0 {
		if err := json.Unmarshal(req, &lr); err != nil {
			return errorEnvelope("invalid_request", "bad lifecycle payload: "+err.Error())
		}
	}
	p, err := parsePolicy(lr.ConfigYAML)
	if err != nil {
		return errorEnvelope("invalid_config", err.Error())
	}
	state.Store(p)
	quiescing.Store(false)
	selections.reset()
	return okEnvelope(registrationResponse{
		SchemaVersion: 1,
		Metadata: registrationMetadata{
			Name:             pluginName,
			Version:          pluginVersion,
			Author:           "FFatTiger",
			GitHubRepository: "https://github.com/FFatTiger/cpa-key-account-bind",
			Description:      "Bind downstream API keys to specific upstream credentials (auth files) at scheduler.pick time.",
			ConfigFields: []configField{
				{
					Name:        "bindings",
					Type:        "array",
					Description: "Per-key bindings, one entry per line: key=allowGlob1,allowGlob2 (globs match auth file names, case-insensitive). Compact form: \"sk-a=team-*.json,vip-*\"",
				},
				{
					Name:        "unbound",
					Type:        "enum",
					EnumValues:  []string{"passthrough", "deny"},
					Description: "What to do with downstream keys that have no binding: passthrough (host native scheduling) or deny.",
				},
				{
					Name:        "strategy",
					Type:        "enum",
					EnumValues:  []string{strategyRoundRobin, strategyWeightedRoundRobin, strategyFillFirst},
					Description: "Scheduling strategy inside each key's allowed credential set. Mirrors CPA routing.strategy; default is round-robin.",
				},
				{
					Name:        "proxy_required",
					Type:        "boolean",
					Default:     false,
					Description: "Only allow credentials with an account-level proxy_url. When enabled, unbound passthrough keys are selected from the proxy-assigned pool instead of delegating the full candidate set.",
				},
			},
		},
		Capabilities: registrationCapability{Scheduler: true},
	})
}

// handleQuiesce participates in CPA's versioned hot-reload lifecycle. It does
// not interrupt a scheduler.pick already running. New picks that race with the
// lifecycle barrier return a retryable coded error, and CPA retries them on the
// newly registered instance. A rollback plugin.reconfigure clears the barrier.
func handleQuiesce() []byte {
	quiescing.Store(true)
	return okEnvelope(struct{}{})
}

// handlePick implements scheduler.pick.
//
// Decision table:
//
//	downstream key | binding | proxy_required | outcome
//	----------------+---------+----------------+------------------------------------------
//	(none found)    | -       | false          | Handled=false (host native scheduling)
//	present         | none    | false          | unbound policy decides as before
//	present         | none    | true           | select from proxy-assigned candidates when passthrough
//	present         | set     | either         | filter by allow globs and, when enabled, proxy assignment
//
// Errors (not Handled=false) make the host fail the request outright; it
// never reschedules on its own after a scheduler error. That is the isolation
// guarantee: a bound key either lands on an allowed credential or the request
// fails loudly.
func handlePick(req []byte) []byte {
	if quiescing.Load() {
		return errorEnvelope("plugin_quiesced", "key-account-bind: plugin is quiescing for hot reload")
	}
	var pr schedulerPickRequest
	if err := json.Unmarshal(req, &pr); err != nil {
		return errorEnvelope("invalid_request", "bad scheduler payload: "+err.Error())
	}
	p := state.Load()
	if p == nil {
		// Not configured (yet): never gate traffic.
		return okEnvelope(schedulerPickResponse{Handled: false})
	}

	key := extractDownstreamKey(pr.Options.Headers)
	if key == "" && !p.proxyRequired {
		// Caller identity not visible from headers (e.g. query-param key or
		// internal calls). We cannot enforce a binding, so defer to host.
		return okEnvelope(schedulerPickResponse{Handled: false})
	}

	b := p.bindingFor(key)
	if key == "" && p.proxyRequired && len(p.byKey) > 0 {
		return errorEnvelope("key_not_visible",
			"key-account-bind: cannot enforce explicit bindings because the downstream key is not present in request headers")
	}
	if b == nil {
		if !p.proxyRequired && p.unboundPassthrough {
			return okEnvelope(schedulerPickResponse{Handled: false})
		}
		if !p.unboundPassthrough {
			return errorEnvelope("key_not_bound",
				fmt.Sprintf("key-account-bind: downstream key is not bound to any credential group (unbound=deny)"))
		}
	}

	allowed := make([]schedulerAuthCandidate, 0, len(pr.Candidates))
	proxyState := map[string]bool(nil)
	if p.proxyRequired {
		var err error
		proxyState, err = currentProxyAssignmentProvider().assigned(pr.Candidates)
		if err != nil {
			return errorEnvelope("proxy_state_unavailable",
				fmt.Sprintf("key-account-bind: cannot inspect account proxy assignments: %v", err))
		}
	}
	for _, cand := range pr.Candidates {
		if b != nil && !b.matches(cand.ID) {
			continue
		}
		if !candidateUsable(cand.Status) {
			continue
		}
		if p.proxyRequired && !proxyState[cand.ID] {
			continue
		}
		allowed = append(allowed, cand)
	}
	if len(allowed) == 0 {
		// Isolation guard: DO NOT return Handled=false here — that would let
		// the host schedule any candidate and silently break isolation.
		message := fmt.Sprintf("key-account-bind: no eligible credential for this key among %d candidate(s)", len(pr.Candidates))
		if p.proxyRequired {
			message = fmt.Sprintf("key-account-bind: no eligible credential with an assigned proxy among %d candidate(s)", len(pr.Candidates))
		}
		return errorEnvelope("auth_not_bound", message)
	}

	scopeKey := key
	if scopeKey == "" {
		scopeKey = "proxy-required"
	}
	picked, ok := selectAllowed(p.strategy, selectionScope(scopeKey, pr), allowed, requestProviders(pr))
	if !ok {
		return errorEnvelope("auth_unavailable",
			fmt.Sprintf("key-account-bind: no eligible credential for strategy %s", p.strategy))
	}
	return okEnvelope(schedulerPickResponse{AuthID: picked.ID, Handled: true})
}
