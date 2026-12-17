package storage

import (
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestKeyUsageStore: Record inserts a kid's time and later only moves it
// forward (an older time leaves the row), several kids go in one call, List
// returns them by kid, and a malformed kid is refused before anything is
// written.
func TestKeyUsageStore(t *testing.T) {
	pool := freshPool(t)
	ctx := t.Context()
	s := NewKeyUsageStore(pool)

	got, err := s.List(ctx)
	require.NoError(t, err)
	assert.Empty(t, got)
	require.NoError(t, s.Record(ctx, nil), "nothing to record")

	t0 := time.Date(2030, 1, 2, 3, 4, 5, 123456000, time.UTC)
	require.NoError(t, s.Record(ctx, []KeyUsage{
		{KID: "ffffffffffffffff", LastOpenedAt: t0},
		{KID: "0123456789abcdef", LastOpenedAt: t0.Add(time.Minute)},
	}))
	require.NoError(t, s.Record(ctx, []KeyUsage{
		{KID: "ffffffffffffffff", LastOpenedAt: t0.Add(-time.Hour)}, // older: kept as it was
		{KID: "0123456789abcdef", LastOpenedAt: t0.Add(2 * time.Minute)},
	}))
	got, err = s.List(ctx)
	require.NoError(t, err)
	require.Len(t, got, 2)
	assert.Equal(t, "0123456789abcdef", got[0].KID, "ordered by kid")
	assert.True(t, got[0].LastOpenedAt.Equal(t0.Add(2*time.Minute)), "moved forward: %s", got[0].LastOpenedAt)
	assert.Equal(t, "ffffffffffffffff", got[1].KID)
	assert.True(t, got[1].LastOpenedAt.Equal(t0), "an older time does not move it back: %s", got[1].LastOpenedAt)

	for _, kid := range []string{"", "0123456789ABCDEF", "0123456789abcde", "0123456789abcdef0", "../../etc/passwd"} {
		err := s.Record(ctx, []KeyUsage{{KID: "1111111111111111", LastOpenedAt: t0}, {KID: kid, LastOpenedAt: t0}})
		assert.Error(t, err, "kid %q", kid)
	}
	got, err = s.List(ctx)
	require.NoError(t, err)
	assert.Len(t, got, 2, "a refused batch writes nothing")
}
