//go:build !linux

package tun

import (
	"os"
)

func NewAutoRedirect(options AutoRedirectOptions) (AutoRedirect, error) {
	return nil, os.ErrInvalid
}

func HoldNATHooks(tableName string) (func() error, error) {
	return nil, os.ErrInvalid
}

func HoldConntrack(tableName string) (func() error, error) {
	return nil, os.ErrInvalid
}
