package hardid

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// Official client behaviour: ECAgent computes the fingerprint once and caches
// it (in memory and in its AgentCache file), so a transient failure to read the
// MAC/hostname never changes the identity the gateway has bound.
//
// CollectCached mirrors that: it reuses the previous value when a fresh read
// fails or comes back with the placeholder MAC.

// Load reads a previously cached fingerprint from path.
func Load(path string) (Info, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return Info{}, err
	}

	var info Info
	if err := json.Unmarshal(data, &info); err != nil {
		return Info{}, fmt.Errorf("hardid: parse cache: %w", err)
	}
	if !info.Valid() {
		return Info{}, errors.New("hardid: cache entry is invalid")
	}

	return info, nil
}

// Save writes info to path. The file is written with 0600; callers may ignore
// the error because the cache is only an optimisation.
func Save(path string, info Info) error {
	if !info.Valid() {
		return errors.New("hardid: refusing to cache invalid fingerprint")
	}

	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	data, err := json.Marshal(info)
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(path), ".hardid-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}

	return os.Rename(tmp.Name(), path)
}

// CollectCached computes the fingerprint, falling back to the cache at path when
// the fresh value is unusable. An empty path disables caching.
func CollectCached(path string) (Info, error) {
	return collectCached(path, Collect)
}

func collectCached(path string, collect func() (Info, error)) (Info, error) {
	var cached Info
	cacheErr := errors.New("hardid: cache disabled")
	if path != "" {
		cached, cacheErr = Load(path)
	}

	fresh, err := collect()
	if err != nil {
		if cacheErr == nil {
			return cached, nil
		}
		return Info{}, err
	}

	// Keep the cached (already registered) identity when the fresh read only
	// yielded the placeholder MAC, e.g. because the adapter was down.
	if !fresh.hasUsableMAC() && cacheErr == nil && cached.hasUsableMAC() {
		return cached, nil
	}

	if path != "" && fresh.Valid() {
		_ = Save(path, fresh)
	}

	return fresh, nil
}
