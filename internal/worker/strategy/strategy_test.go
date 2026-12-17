package strategy

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/core/flowspec"
)

type nopStrategy struct{}

func (nopStrategy) Run(context.Context, flowspec.FlowSpec) (RunResult, error) {
	return RunResult{}, nil
}

// TestRegistry_KeysAreTheFlowSpecStrategies is the parity test between the
// strategy names a flow spec may carry (declared in internal/core/flowspec,
// which never imports the worker) and the registry: a registry with exactly
// those names passes Check, and the names are eclat and cube.
func TestRegistry_KeysAreTheFlowSpecStrategies(t *testing.T) {
	assert.Equal(t, []flowspec.StrategyKind{flowspec.StrategyEclat, flowspec.StrategyCube}, flowspec.Strategies())

	r := Registry{}
	for _, name := range flowspec.Strategies() {
		r[name] = nopStrategy{}
	}
	require.NoError(t, r.Check())
	assert.Equal(t, []flowspec.StrategyKind{flowspec.StrategyCube, flowspec.StrategyEclat}, r.Keys(), "sorted")
}

// TestRegistry_CheckRefusesDrift: a missing name, a name no spec can carry
// and a nil implementation are each refused, all of them named in the error.
func TestRegistry_CheckRefusesDrift(t *testing.T) {
	cases := map[string]Registry{
		"missing cube":   {flowspec.StrategyEclat: nopStrategy{}},
		"extra name":     {flowspec.StrategyEclat: nopStrategy{}, flowspec.StrategyCube: nopStrategy{}, "kmeans": nopStrategy{}},
		"nil cube":       {flowspec.StrategyEclat: nopStrategy{}, flowspec.StrategyCube: nil},
		"empty registry": {},
	}
	for name, r := range cases {
		t.Run(name, func(t *testing.T) {
			assert.Error(t, r.Check())
		})
	}

	err := Registry{"kmeans": nopStrategy{}}.Check()
	require.Error(t, err)
	for _, want := range []string{`"eclat"`, `"cube"`, `"kmeans"`} {
		assert.Contains(t, err.Error(), want)
	}
}

// TestNewRuleStats: conversion is target ÷ method events, null when the
// cluster has no method events.
func TestNewRuleStats(t *testing.T) {
	st := NewRuleStats(10, 2)
	assert.Equal(t, int64(10), st.Support)
	if assert.NotNil(t, st.Conversion) {
		assert.Equal(t, 0.25, *st.Conversion)
	}
	assert.Nil(t, NewRuleStats(5, 5).Conversion)
	assert.Nil(t, NewRuleStats(0, 0).Conversion)
}
