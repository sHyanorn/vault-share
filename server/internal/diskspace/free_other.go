//go:build !unix

package diskspace

import "math"

// Free is not measured on this platform, where nothing counts as full.
func Free(string) (uint64, error) {
	return math.MaxUint64, nil
}
