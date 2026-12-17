package app

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/SignalGate/signalgate/internal/config"
	"github.com/SignalGate/signalgate/internal/model"
	"github.com/SignalGate/signalgate/internal/sink"
)

// TestSinkConfig_MapsEverySetting: the ClickHouse sink gets the Common
// connection (CH_TLS included), SINK_BUFFER and the flush interval, field
// for field; the batch is left to the sink's default.
func TestSinkConfig_MapsEverySetting(t *testing.T) {
	cfg := config.Server{
		Common: config.Common{
			CHHost: "ch.example.test", CHPort: "9440", CHDatabase: "sg", CHUser: "writer", CHPassword: "pw", CHTLS: true,
		},
		SinkBuffer: 2000,
	}
	assert.Equal(t, sink.ClickHouseConfig{
		Host: "ch.example.test", Port: "9440", Database: "sg", User: "writer", Password: "pw", TLS: true,
		Buffer: 2000, Flush: time.Second,
	}, sinkConfig(cfg))
}

// TestSinkDefaults_AgreeWithTheConfig: the config's SINK_BUFFER default is
// the sink's own (10000 rows), so an unset variable and a zero field mean
// the same.
func TestSinkDefaults_AgreeWithTheConfig(t *testing.T) {
	assert.Equal(t, sink.DefaultBuffer, config.DefaultSinkBuffer)
}

// closeRecorder is a Sink that records the context Close gets.
type closeRecorder struct {
	ctx      context.Context
	live     error // ctx.Err() while Close ran
	deadline time.Time
	err      error
}

func (r *closeRecorder) SendCheck(*model.Event) {}
func (r *closeRecorder) SendEvent(*model.Event) {}
func (r *closeRecorder) Close(ctx context.Context) error {
	r.ctx = ctx
	r.live = ctx.Err()
	r.deadline, _ = ctx.Deadline()
	return r.err
}

// TestCloseSink_DrainsWithItsOwnDeadline: at shutdown the run context is
// already cancelled; closeSink still gives the sink a live context that ends
// after sinkDrainTimeout, and a failed drain is only logged.
func TestCloseSink_DrainsWithItsOwnDeadline(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rec := &closeRecorder{err: errors.New("drain cut short")}
	start := time.Now()
	closeSink(ctx, rec)

	require.NotNil(t, rec.ctx, "closeSink did not call Close")
	assert.NoError(t, rec.live, "the drain context must be live although the run context is cancelled")
	assert.WithinDuration(t, start.Add(sinkDrainTimeout), rec.deadline, time.Second)
	assert.Equal(t, 5*time.Second, sinkDrainTimeout)
	assert.ErrorIs(t, rec.ctx.Err(), context.Canceled, "the drain context is released once Close returns")
}
