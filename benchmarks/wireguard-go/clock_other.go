//go:build !windows

package main

import "time"

var origin = time.Now()

func clockNow() int64                       { return time.Since(origin).Nanoseconds() }
func clockMilliseconds(start int64) float64 { return float64(clockNow()-start) / 1e6 }
