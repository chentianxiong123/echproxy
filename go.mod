module github.com/chentianxiong123/echproxy

go 1.26.0

toolchain go1.26.12

require (
	github.com/refraction-networking/utls v1.8.2
	golang.org/x/net v0.65.0
)

require (
	github.com/andybalholm/brotli v1.3.0 // indirect
	github.com/klauspost/compress v1.20.2 // indirect
	golang.org/x/crypto v0.61.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	golang.org/x/text v0.45.0 // indirect
)

replace github.com/refraction-networking/utls => ./third_party/utls
