package syncer

import (
	"fmt"
	"slices"
	"strings"

	"github.com/dowhaus/unifisync/internal/config"
)

func diffPtr[T comparable](diffs *[]string, field string, desired *T, live *T, secret bool) {
	if desired == nil || *desired == *live {
		return
	}
	if secret {
		*diffs = append(*diffs, field+": [redacted] -> [redacted]")
	} else {
		*diffs = append(*diffs, fmt.Sprintf("%s: %v -> %v", field, *live, *desired))
	}
	*live = *desired
}

func diffRequiredString(diffs *[]string, field string, desired string, live *string) {
	if desired == "" || desired == *live {
		return
	}
	*diffs = append(*diffs, fmt.Sprintf("%s: %q -> %q", field, *live, desired))
	*live = desired
}

func diffStringSlice(diffs *[]string, field string, desired []string, live *[]string) {
	if desired == nil {
		return
	}
	want := normalizeSlice(desired)
	have := normalizeSlice(*live)
	if slices.Equal(want, have) {
		return
	}
	*diffs = append(*diffs, fmt.Sprintf("%s: %v -> %v", field, have, want))
	*live = slices.Clone(desired)
}

func normalizeSlice(items []string) []string {
	if len(items) == 0 {
		return nil
	}
	return config.SortedUnique(items)
}

func diffStringSliceExact(diffs *[]string, field string, desired []string, live *[]string) {
	if slices.Equal(desired, *live) {
		return
	}
	*diffs = append(*diffs, fmt.Sprintf("%s: %v -> %v", field, *live, desired))
	*live = slices.Clone(desired)
}

func resolveID(kind, name string, idByName map[string]string) (string, error) {
	if name == "" {
		return "", nil
	}
	id, ok := idByName[name]
	if !ok {
		return "", fmt.Errorf("unknown %s %q", kind, name)
	}
	return id, nil
}

func resolveNetworkIDs(names []string, idByName map[string]string) ([]string, error) {
	out := make([]string, 0, len(names))
	for _, name := range names {
		id, err := resolveID("network", name, idByName)
		if err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, nil
}

func namesForIDs(ids []string, nameByID map[string]string) []string {
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if name := nameByID[id]; name != "" {
			out = append(out, name)
		} else {
			out = append(out, id)
		}
	}
	return config.SortedUnique(out)
}

func strPtrIfNonEmpty(v string) *string {
	if v == "" {
		return nil
	}
	return &v
}

func strPtrName(id string, nameByID map[string]string) *string {
	if id == "" {
		return nil
	}
	if name := nameByID[id]; name != "" {
		return &name
	}
	return &id
}

func intPtrIfNonZero(v int) *int {
	if v == 0 {
		return nil
	}
	return &v
}

func compactNonEmpty(items ...string) []string {
	var out []string
	for _, item := range items {
		if item != "" {
			out = append(out, item)
		}
	}
	return out
}

func formatSummaryDiffs(diffs []string) string {
	return strings.Join(diffs, ", ")
}

func boolPtrIfTrue(v bool) *bool {
	if !v {
		return nil
	}
	return &v
}
