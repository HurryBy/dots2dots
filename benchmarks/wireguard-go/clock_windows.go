package main

import (
	"syscall"
	"unsafe"
)

// Match Rust Instant's Windows QPC source instead of Go's coarser interrupt clock.
var kernel = syscall.NewLazyDLL("kernel32.dll")
var qpc = kernel.NewProc("QueryPerformanceCounter")
var qpf = kernel.NewProc("QueryPerformanceFrequency")
var frequency = func() int64 {
	var value int64
	ok, _, err := qpf.Call(uintptr(unsafe.Pointer(&value)))
	if ok == 0 {
		panic(err)
	}
	return value
}()

func clockNow() int64 {
	var value int64
	ok, _, err := qpc.Call(uintptr(unsafe.Pointer(&value)))
	if ok == 0 {
		panic(err)
	}
	return value
}
func clockMilliseconds(start int64) float64 {
	return float64(clockNow()-start) * 1000 / float64(frequency)
}
