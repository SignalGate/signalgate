module github.com/SignalGate/signalgate/examples/go

go 1.22

require github.com/SignalGate/signalgate/clients/go v0.0.0

// Until the first clients/go release, the client comes from this checkout.
replace github.com/SignalGate/signalgate/clients/go => ../../clients/go
