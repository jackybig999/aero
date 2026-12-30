module ccbench

go 1.26.0

toolchain go1.27.5

require github.com/quic-go/quic-go v0.67.0

require (
	github.com/aero-protocol/aero v0.0.0
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace github.com/quic-go/quic-go => ../../third_party/quic-go

replace github.com/aero-protocol/aero => ../..
