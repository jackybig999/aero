module github.com/aero-protocol/aero

go 1.26.0

toolchain go1.27.5

require (
	github.com/jchv/go-webview2 v0.0.0-20260205173254-56598839c808
	github.com/quic-go/connect-ip-go v0.9.0
	github.com/quic-go/masque-go v0.7.0
	github.com/quic-go/quic-go v0.67.0
	github.com/yosida95/uritemplate/v3 v3.0.2
	golang.org/x/crypto v0.62.0
	golang.org/x/net v0.65.0
	golang.org/x/sync v0.25.0
	golang.org/x/sys v0.51.0
	golang.org/x/time v0.16.0
	golang.zx2c4.com/wintun v0.0.0-20230126152724-0fa3db229ce2
	golang.zx2c4.com/wireguard/windows v1.1.1
	gopkg.in/yaml.v3 v3.0.1
	modernc.org/sqlite v1.64.0
)

require (
	github.com/dunglas/httpsfv v1.1.1 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/google/uuid v1.6.0 // indirect
	github.com/jchv/go-winloader v0.0.0-20250406163304-c1995be93bd1 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.1.0 // indirect
	github.com/quic-go/qpack v0.6.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	golang.org/x/text v0.45.0 // indirect
	golang.org/x/tools v0.54.0 // indirect
	modernc.org/libc v1.80.1 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.12.1 // indirect
)

replace github.com/quic-go/connect-ip-go => ./third_party/connect-ip-go

replace github.com/quic-go/quic-go => ./third_party/quic-go
