package main

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	runtimeDebug "runtime/debug"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sagernet/sing-box"
	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing-box/common/process"
	C "github.com/sagernet/sing-box/constant"
	"github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/json"
	"github.com/sagernet/sing/common/json/badjson"
	"github.com/sagernet/sing/service"

	"github.com/spf13/cobra"
)

var commandRun = &cobra.Command{
	Use:   "run",
	Short: "Run service",
	Run: func(cmd *cobra.Command, args []string) {
		err := run()
		if err != nil {
			log.Fatal(err)
		}
	},
}

// Polaris desktop's non-TUN RunMain passes this once for the lifetime of the process.
var polarisDisableProcessLookup = !C.IsAndroid && !C.IsIos && os.Getenv("POLARIS_DISABLE_PROCESS_LOOKUP") == "1"

func init() {
	mainCommand.AddCommand(commandRun)
}

type OptionsEntry struct {
	content []byte
	path    string
	options option.Options
}

func readConfigAt(path string) (*OptionsEntry, error) {
	var (
		configContent []byte
		err           error
	)
	if path == "stdin" {
		configContent, err = io.ReadAll(os.Stdin)
	} else {
		configContent, err = os.ReadFile(path)
	}
	if err != nil {
		return nil, E.Cause(err, "read config at ", path)
	}
	options, err := json.UnmarshalExtendedContext[option.Options](globalCtx, configContent)
	if err != nil {
		return nil, E.Cause(err, "decode config at ", path)
	}
	return &OptionsEntry{
		content: configContent,
		path:    path,
		options: options,
	}, nil
}

func readConfig() ([]*OptionsEntry, error) {
	var optionsList []*OptionsEntry
	for _, path := range configPaths {
		optionsEntry, err := readConfigAt(path)
		if err != nil {
			return nil, err
		}
		optionsList = append(optionsList, optionsEntry)
	}
	for _, directory := range configDirectories {
		entries, err := os.ReadDir(directory)
		if err != nil {
			return nil, E.Cause(err, "read config directory at ", directory)
		}
		for _, entry := range entries {
			if !strings.HasSuffix(entry.Name(), ".json") || entry.IsDir() {
				continue
			}
			optionsEntry, err := readConfigAt(filepath.Join(directory, entry.Name()))
			if err != nil {
				return nil, err
			}
			optionsList = append(optionsList, optionsEntry)
		}
	}
	sort.Slice(optionsList, func(i, j int) bool {
		return optionsList[i].path < optionsList[j].path
	})
	return optionsList, nil
}

func readConfigAndMerge() (option.Options, error) {
	optionsList, err := readConfig()
	if err != nil {
		return option.Options{}, err
	}
	return mergeOptionsList(optionsList)
}

func mergeOptionsList(optionsList []*OptionsEntry) (option.Options, error) {
	if len(optionsList) == 1 {
		return optionsList[0].options, nil
	}
	var (
		mergedMessage json.RawMessage
		err           error
	)
	for _, options := range optionsList {
		mergedMessage, err = badjson.MergeJSON(globalCtx, options.options.RawMessage, mergedMessage, false)
		if err != nil {
			return option.Options{}, E.Cause(err, "merge config at ", options.path)
		}
	}
	var mergedOptions option.Options
	err = mergedOptions.UnmarshalJSONContext(globalCtx, mergedMessage)
	if err != nil {
		return option.Options{}, E.Cause(err, "unmarshal merged config")
	}
	return mergedOptions, nil
}

func create(options option.Options, persist func(box.RuntimeIdentity, []byte) error, persistenceMode string) (*box.Box, context.CancelFunc, error) {
	if disableColor {
		if options.Log == nil {
			options.Log = &option.LogOptions{}
		}
		options.Log.DisableColor = true
	}
	ctx, cancel := context.WithCancel(service.ExtendContext(globalCtx))
	if polarisDisableProcessLookup && !slices.ContainsFunc(options.Inbounds, func(inbound option.Inbound) bool { return inbound.Type == C.TypeTun }) {
		ctx = process.ContextWithLookupDisabled(ctx)
	}
	if envelope := options.PolarisWindowsDirectory; envelope != nil &&
		envelope.Version == option.WindowsDirectoryEmptyStandaloneVersion &&
		workingDir != "" && resourceDirectory != "" &&
		len(configPaths) == 1 && len(configDirectories) == 0 {
		// The helper passes stdin. A direct run retains its existing exact-file
		// persistence and qualifies only with the profile in the explicit root.
		path := configPaths[0]
		if path == "stdin" || workingDir == resourceDirectory &&
			filepath.IsAbs(path) && filepath.Dir(path) == resourceDirectory {
			ctx = adapter.ContextWithTailscaleWindowsStartupRoot(ctx, resourceDirectory)
		}
	}
	if disableColor {
		ctx = box.ContextWithRuntimeLogDisableColor(ctx)
	}
	instance, err := box.New(box.Options{
		Context:                    ctx,
		Options:                    options,
		NetworkNamespaceHolderArgs: []string{"/proc/self/exe", commandNetnsHolder.Use},
	})
	if err != nil {
		cancel()
		return nil, nil, E.Cause(err, "create service")
	}

	if persist != nil && instance.RuntimeCapabilities().Identity.Incarnation != "" {
		if err := instance.BindRuntimePersistenceOptions(persist, persistenceMode, true); err != nil {
			cancel()
			_ = instance.Close()
			return nil, nil, E.Cause(err, "bind configuration persistence")
		}
	}

	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer func() {
		signal.Stop(osSignals)
		close(osSignals)
	}()
	startCtx, finishStart := context.WithCancel(context.Background())
	go func() {
		_, loaded := <-osSignals
		if loaded {
			cancel()
			closeMonitor(startCtx)
		}
	}()
	err = instance.Start()
	finishStart()
	if err != nil {
		cancel()
		err = E.Cause(err, "start service")
		// Start already closed the Box. Retrieve its retained cleanup result.
		if closeErr := instance.CloseWithResult(); closeErr != nil {
			log.Error(runtimeCleanupDiagnosticMessage(func() any { return instance.RuntimeCleanupSnapshot() }))
			err = errors.Join(err, E.Cause(closeErr, "sing-box did not close properly"))
		}
		return nil, nil, err
	}
	return instance, cancel, nil
}

type runConfiguration struct {
	options         option.Options
	persist         func(box.RuntimeIdentity, []byte) error
	persistenceMode string
}

func prepareReload() (*runConfiguration, error) {
	entries, err := readConfig()
	if err != nil {
		return nil, err
	}
	options, err := mergeOptionsList(entries)
	if err != nil {
		return nil, err
	}
	// Reparse the captured JSON so defaults filled by validation constructors
	// cannot mutate the options used to start the replacement.
	var validationOptions option.Options
	if err := validationOptions.UnmarshalJSONContext(globalCtx, options.RawMessage); err != nil {
		return nil, err
	}
	if err := checkOptions(validationOptions); err != nil {
		return nil, err
	}
	persist, persistenceMode, err := cliRuntimePersistence(entries)
	if err != nil {
		return nil, err
	}
	return &runConfiguration{options: options, persist: persist, persistenceMode: persistenceMode}, nil
}

func run() error {
	optionsList, err := readConfig()
	if err != nil {
		return err
	}
	options, err := mergeOptionsList(optionsList)
	if err != nil {
		return err
	}
	err = runInUserNamespaceIfNeeded(options, optionsList)
	if err != nil {
		return err
	}
	osSignals := make(chan os.Signal, 1)
	signal.Notify(osSignals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(osSignals)
	persist, persistenceMode, err := cliRuntimePersistence(optionsList)
	if err != nil {
		return err
	}
	config := &runConfiguration{options: options, persist: persist, persistenceMode: persistenceMode}
	for {
		instance, cancel, createErr := create(config.options, config.persist, config.persistenceMode)
		if createErr != nil {
			return createErr
		}
		runtimeDebug.FreeOSMemory()
		config, err = runUntilSignal(osSignals, prepareReload, cancel, instance.Close, func() any { return instance.RuntimeCleanupSnapshot() })
		if err != nil || config == nil {
			return err
		}
	}
}

// A failed close never permits the caller to create a replacement owner.
func runUntilSignal(signals <-chan os.Signal, prepareReload func() (*runConfiguration, error), cancel context.CancelFunc, closeInstance func() error, snapshot func() any) (*runConfiguration, error) {
	for {
		osSignal := <-signals
		var replacement *runConfiguration
		if osSignal == syscall.SIGHUP {
			var err error
			replacement, err = prepareReload()
			if err != nil {
				log.Error(E.Cause(err, "reload service"))
				continue
			}
		}
		cancel()
		closeCtx, closed := context.WithCancel(context.Background())
		go closeMonitor(closeCtx)
		err := closeInstance()
		closed()
		if err != nil {
			log.Error(runtimeCleanupDiagnosticMessage(snapshot))
			return nil, E.Cause(err, "sing-box did not close properly")
		}
		return replacement, nil
	}
}

func closeMonitor(ctx context.Context) {
	timer := time.NewTimer(C.FatalStopTimeout)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return
	case <-timer.C:
		log.Fatal("sing-box did not close!")
	}
}
