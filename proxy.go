package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
)

const (
	hostAuthListMethod = "host.auth.list"
	hostAuthGetMethod  = "host.auth.get"
)

// proxyAssignmentProvider returns whether each candidate has an account-level
// proxy assignment. The interface keeps scheduler decisions testable without
// loading a native CPA host.
type proxyAssignmentProvider interface {
	assigned(candidates []schedulerAuthCandidate) (map[string]bool, error)
}

var configuredProxyAssignmentProvider = struct {
	sync.RWMutex
	provider proxyAssignmentProvider
}{
	provider: newCallbackProxyAssignmentProvider(),
}

func currentProxyAssignmentProvider() proxyAssignmentProvider {
	configuredProxyAssignmentProvider.RLock()
	defer configuredProxyAssignmentProvider.RUnlock()
	return configuredProxyAssignmentProvider.provider
}

// setProxyAssignmentProviderForTest replaces the provider for focused tests
// and returns a restore function. It is intentionally package-private.
func setProxyAssignmentProviderForTest(provider proxyAssignmentProvider) func() {
	configuredProxyAssignmentProvider.Lock()
	previous := configuredProxyAssignmentProvider.provider
	if provider == nil {
		provider = newCallbackProxyAssignmentProvider()
	}
	configuredProxyAssignmentProvider.provider = provider
	configuredProxyAssignmentProvider.Unlock()
	return func() {
		configuredProxyAssignmentProvider.Lock()
		configuredProxyAssignmentProvider.provider = previous
		configuredProxyAssignmentProvider.Unlock()
	}
}

func resetProxyAssignmentCache() {
	configuredProxyAssignmentProvider.RLock()
	provider := configuredProxyAssignmentProvider.provider
	configuredProxyAssignmentProvider.RUnlock()
	if callbackProvider, ok := provider.(*callbackProxyAssignmentProvider); ok {
		callbackProvider.reset()
	}
}

// callbackProxyAssignmentProvider uses the official host auth callbacks. It
// asks for the auth list once per pick, then only fetches physical JSON when a
// candidate's file fingerprint changed. Raw credential JSON is parsed in
// memory and never logged or returned to the scheduler caller.
type callbackProxyAssignmentProvider struct {
	mu    sync.Mutex
	cache map[string]proxyCacheEntry
	call  func(method string, payload any) (json.RawMessage, error)
}

type proxyCacheEntry struct {
	fingerprint string
	assigned    bool
}

func newCallbackProxyAssignmentProvider() *callbackProxyAssignmentProvider {
	return &callbackProxyAssignmentProvider{
		cache: make(map[string]proxyCacheEntry),
		call:  callHostJSON,
	}
}

func (p *callbackProxyAssignmentProvider) reset() {
	p.mu.Lock()
	p.cache = make(map[string]proxyCacheEntry)
	p.mu.Unlock()
}

func (p *callbackProxyAssignmentProvider) assigned(candidates []schedulerAuthCandidate) (map[string]bool, error) {
	result := make(map[string]bool, len(candidates))
	if len(candidates) == 0 {
		return result, nil
	}
	needsHostLookup := false
	for _, candidate := range candidates {
		if _, ok := candidateProxyMetadata(candidate); !ok {
			needsHostLookup = true
			break
		}
	}
	if !needsHostLookup {
		for _, candidate := range candidates {
			assigned, _ := candidateProxyMetadata(candidate)
			result[candidate.ID] = assigned
		}
		return result, nil
	}

	entries, err := p.listEntries()
	if err != nil {
		return nil, err
	}
	for _, candidate := range candidates {
		if assigned, ok := candidateProxyMetadata(candidate); ok {
			result[candidate.ID] = assigned
			continue
		}

		entry, ok := findAuthEntry(entries, candidate.ID)
		if !ok {
			// Runtime-only/config credentials cannot have a proxy-pool
			// assignment stored in an auth file.
			result[candidate.ID] = false
			continue
		}
		if assigned, ok := authEntryProxyAssignment(entry); ok {
			result[candidate.ID] = assigned
			continue
		}

		fingerprint := entryFingerprint(entry)
		cacheKey := entry.AuthIndex
		if cacheKey == "" {
			cacheKey = entry.ID
		}
		if fingerprint != "" {
			p.mu.Lock()
			cached, exists := p.cache[cacheKey]
			p.mu.Unlock()
			if exists && cached.fingerprint == fingerprint {
				result[candidate.ID] = cached.assigned
				continue
			}
		}

		assigned, err := p.fetchAuthJSONAssignment(entry)
		if err != nil {
			return nil, err
		}
		result[candidate.ID] = assigned
		if fingerprint != "" {
			p.mu.Lock()
			p.cache[cacheKey] = proxyCacheEntry{fingerprint: fingerprint, assigned: assigned}
			p.mu.Unlock()
		}
	}
	return result, nil
}

type hostAuthListResponse struct {
	Files []hostAuthFileEntry `json:"files"`
}

type hostAuthFileEntry struct {
	ID            string    `json:"id,omitempty"`
	AuthIndex     string    `json:"auth_index,omitempty"`
	Name          string    `json:"name"`
	Path          string    `json:"path,omitempty"`
	RuntimeOnly   bool      `json:"runtime_only,omitempty"`
	ProxyURL      string    `json:"proxy_url,omitempty"`
	HasProxy      *bool     `json:"has_proxy,omitempty"`
	ProxyAssigned *bool     `json:"proxy_assigned,omitempty"`
	Size          int64     `json:"size,omitempty"`
	ModTime       time.Time `json:"modtime,omitempty"`
	UpdatedAt     time.Time `json:"updated_at,omitempty"`
}

type hostAuthGetResponse struct {
	AuthIndex string          `json:"auth_index"`
	JSON      json.RawMessage `json:"json"`
}

func (p *callbackProxyAssignmentProvider) listEntries() ([]hostAuthFileEntry, error) {
	raw, err := p.call(hostAuthListMethod, map[string]any{})
	if err != nil {
		return nil, err
	}
	var response hostAuthListResponse
	if err := json.Unmarshal(raw, &response); err == nil && response.Files != nil {
		return response.Files, nil
	}
	// Older hosts and test doubles may return the array directly.
	var files []hostAuthFileEntry
	if err := json.Unmarshal(raw, &files); err != nil {
		return nil, fmt.Errorf("decode host.auth.list: %w", err)
	}
	return files, nil
}

func findAuthEntry(entries []hostAuthFileEntry, candidateID string) (hostAuthFileEntry, bool) {
	for _, entry := range entries {
		if entry.ID == candidateID || entry.Name == candidateID || entry.AuthIndex == candidateID {
			return entry, true
		}
	}
	for _, entry := range entries {
		if strings.EqualFold(entry.ID, candidateID) || strings.EqualFold(entry.Name, candidateID) || strings.EqualFold(entry.AuthIndex, candidateID) {
			return entry, true
		}
	}
	return hostAuthFileEntry{}, false
}

func authEntryProxyAssignment(entry hostAuthFileEntry) (bool, bool) {
	if entry.ProxyAssigned != nil {
		return *entry.ProxyAssigned, true
	}
	if entry.HasProxy != nil {
		return *entry.HasProxy, true
	}
	if strings.TrimSpace(entry.ProxyURL) != "" {
		return hasAssignedProxy(entry.ProxyURL), true
	}
	return false, false
}

func entryFingerprint(entry hostAuthFileEntry) string {
	if entry.ModTime.IsZero() && entry.UpdatedAt.IsZero() && entry.Size == 0 {
		return ""
	}
	return strings.Join([]string{
		entry.ModTime.UTC().Format(time.RFC3339Nano),
		entry.UpdatedAt.UTC().Format(time.RFC3339Nano),
		fmt.Sprintf("%d", entry.Size),
	}, "|")
}

func (p *callbackProxyAssignmentProvider) fetchAuthJSONAssignment(entry hostAuthFileEntry) (bool, error) {
	if strings.TrimSpace(entry.AuthIndex) == "" {
		return false, nil
	}
	raw, err := p.call(hostAuthGetMethod, map[string]string{"auth_index": entry.AuthIndex})
	if err != nil {
		return false, err
	}
	var response hostAuthGetResponse
	if err := json.Unmarshal(raw, &response); err != nil {
		return false, fmt.Errorf("decode host.auth.get: %w", err)
	}
	var payload struct {
		ProxyURL string `json:"proxy_url"`
	}
	if err := json.Unmarshal(response.JSON, &payload); err != nil {
		return false, fmt.Errorf("decode auth proxy assignment: %w", err)
	}
	return hasAssignedProxy(payload.ProxyURL), nil
}

func candidateProxyMetadata(candidate schedulerAuthCandidate) (bool, bool) {
	for _, values := range []map[string]any{candidate.Metadata, stringMapAsAny(candidate.Attributes)} {
		for _, key := range []string{"proxy_assigned", "has_proxy", "proxyAssigned", "hasProxy"} {
			if value, ok := values[key]; ok {
				if assigned, ok := parseBool(value); ok {
					return assigned, true
				}
			}
		}
		if value, ok := values["proxy_url"]; ok {
			if raw, ok := value.(string); ok {
				return hasAssignedProxy(raw), true
			}
		}
	}
	return false, false
}

func stringMapAsAny(values map[string]string) map[string]any {
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]any, len(values))
	for key, value := range values {
		out[key] = value
	}
	return out
}

func parseBool(value any) (bool, bool) {
	switch typed := value.(type) {
	case bool:
		return typed, true
	case string:
		switch strings.ToLower(strings.TrimSpace(typed)) {
		case "1", "true", "yes", "on":
			return true, true
		case "0", "false", "no", "off":
			return false, true
		}
	}
	return false, false
}

func hasAssignedProxy(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "direct", "none":
		return false
	default:
		return true
	}
}
