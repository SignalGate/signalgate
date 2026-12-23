module github.com/SignalGate/signalgate/examples/go

go 1.22

require github.com/SignalGate/signalgate/clients/go v0.0.0

// The client comes from this checkout: the example runs against it.
replace github.com/SignalGate/signalgate/clients/go => ../../clients/go
