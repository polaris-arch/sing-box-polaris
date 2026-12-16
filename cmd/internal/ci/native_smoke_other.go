//go:build !linux

package main

func prepareNativeSmoke(string, map[string]any, map[string][]byte, *nativeSmokeExecution) error {
	return nil
}
