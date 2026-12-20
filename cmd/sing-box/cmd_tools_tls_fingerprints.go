package main

import (
	"fmt"

	"github.com/sagernet/sing-box/common/tls"
	"github.com/sagernet/sing-box/internal/boxruntime"

	"github.com/spf13/cobra"
)

func init() {
	commandTools.AddCommand(&cobra.Command{
		Use: "tls-fingerprints", Short: "Print this core's uTLS profile and build capabilities as JSON", Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			document, err := tls.FingerprintCapabilitiesJSON()
			if err != nil {
				return err
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), document)
			// Keep the strict TLS document unchanged for existing consumers.
			if err == nil && boxruntime.SupportsWindowsTailscaleV2Child() {
				_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "polaris-startup-capability: "+boxruntime.WindowsTailscaleV2Child)
			}
			return err
		},
	})
}
