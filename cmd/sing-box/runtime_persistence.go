package main

import (
	"os"

	box "github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/daemon"
)

func cliRuntimePersistence(entries []*OptionsEntry) (func(box.RuntimeIdentity, []byte) error, string, error) {
	// Even one discovered directory entry is a merge-owned source: adding a
	// second file later changes its meaning. No file is chosen on its behalf.
	if len(configDirectories) != 0 || len(configPaths) != 1 || len(entries) != 1 {
		return nil, "", nil
	}
	if entries[0].path == "stdin" {
		// The parent that writes stdin regenerates it on every start, so it is
		// the authoritative owner and Core has no source to write.
		return requireOwnerAcknowledgement, "app_authoritative_regeneration", nil
	}
	info, err := os.Lstat(entries[0].path)
	if err != nil {
		return nil, "", err
	}
	if !info.Mode().IsRegular() {
		return nil, "", nil
	}
	persist, err := daemon.NewRuntimeFilePersistence(entries[0].path, entries[0].content)
	if err != nil {
		return nil, "", err
	}
	return persist, "exact_configuration_file", nil
}

// Publication is the reload receipt; durability waits for the owner's
// authenticated AcknowledgeRuntimePersistence.
func requireOwnerAcknowledgement(box.RuntimeIdentity, []byte) error {
	return &box.RuntimeOwnerAcknowledgementRequiredError{Mode: "app_authoritative_regeneration"}
}
