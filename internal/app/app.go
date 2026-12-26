package app

import (
	"context"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/containers/winquit/pkg/winquit"
	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/configs"
	"github.com/hazicy/sangfor-connect/internal/hook_func"
	"github.com/hazicy/sangfor-connect/internal/keylog"
	"github.com/hazicy/sangfor-connect/log"
	"github.com/hazicy/sangfor-connect/underlay"
)

// Hooks connects the app runner to CLI/daemon lifecycle callbacks.
type Hooks struct {
	Version     string
	Challenge   authchallenge.Handler
	Stop        <-chan struct{}
	NotifyReady func(func() string) error
	Complete    func(string)
}

// Run starts the VPN client, network stack, and local proxy services, blocking
// until shutdown. It returns the desired process exit code.
func Run(conf configs.Config, hooks Hooks) (code int) {
	log.Init()
	log.Println("Start sconnect " + hooks.Version)
	if conf.DebugDump {
		log.EnableDebug()
	}
	if conf.TUNMode {
		if err := hook_func.CheckTUN(); err != nil {
			log.Printf("TUN setup failed: %v", err)
			return 1
		}
	}

	underlayDialer, underlayErr := underlay.New(underlay.Options{
		InterfaceName:  conf.BindInterface,
		AutoDetect:     conf.AutoDetectInterface,
		DebugPCAPFile:  conf.DebugPCAPFile,
		LocalDNSServer: conf.LocalDNSServer,
	})
	if underlayErr != nil {
		log.Printf("Create underlay dialer: %v", underlayErr)
		return 1
	}
	tlsKeyLogWriter, tlsKeyLogErr := keylog.Open(conf.DebugTLSLogFile)
	if tlsKeyLogErr != nil {
		_ = underlayDialer.Close()
		log.Printf("Create TLS key log: %v", tlsKeyLogErr)
		return 1
	}
	if conf.DebugPCAPFile != "" {
		log.Printf("VPN underlay PCAP capture enabled: %s", conf.DebugPCAPFile)
	}
	if conf.DebugTLSLogFile != "" {
		log.Printf("TLS key logging enabled: %s", conf.DebugTLSLogFile)
	}

	signals := []os.Signal{os.Interrupt, syscall.SIGTERM}
	if hooks.Stop != nil {
		signal.Ignore(syscall.SIGHUP)
	} else {
		signals = append(signals, syscall.SIGHUP)
	}
	shutdown, fail := context.WithCancelCause(context.Background())
	cancelShutdown := func() { fail(nil) }
	defer cancelShutdown()
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, signals...)
	defer signal.Stop(sigCh)
	go func() {
		select {
		case sig := <-sigCh:
			log.Printf("Received signal %q, shutting down...", sig)
			cancelShutdown()
		case <-hooks.Stop:
			log.Println("Received background stop command, shutting down...")
			cancelShutdown()
		case <-shutdown.Done():
		}
	}()

	provider, err := GetProvider(conf.Protocol)
	if err != nil {
		_ = underlayDialer.Close()
		if tlsKeyLogWriter != nil {
			_ = tlsKeyLogWriter.Close()
		}
		log.Printf("VPN protocol error: %v", err)
		return 1
	}

	vpnClient, handle, err := provider.Connect(shutdown, &conf, ConnectDeps{
		OnFailure:       fail,
		Challenge:       hooks.Challenge,
		UnderlayDialer:  underlayDialer,
		TLSKeyLogWriter: tlsKeyLogWriter,
	})
	defer func() {
		cancelShutdown()
		errs := hook_func.ExecTerminalFunc(context.Background())
		ok := handle.Finish(conf)
		result := handle.StopResult(conf, ok)
		if len(errs) > 0 {
			result = "error: local shutdown incomplete, check background.log. " + result
		}
		if hooks.Complete != nil {
			hooks.Complete(result)
		}
		if !ok || len(errs) > 0 {
			code = 1
		}
	}()
	hook_func.RegisterTerminalFunc("CloseUnderlayDialer", func(ctx context.Context) error {
		return underlayDialer.Close()
	})
	if tlsKeyLogWriter != nil {
		hook_func.RegisterTerminalFunc("CloseTLSKeyLog", func(ctx context.Context) error {
			return tlsKeyLogWriter.Close()
		})
	}

	if err != nil {
		log.Printf("VPN client setup error: %s", err)
		return 1
	}
	log.Printf("VPN client started")
	hook_func.RegisterTerminalFunc("CloseVPNClient", func(context.Context) error { vpnClient.Close(); return nil })
	if err := startNetwork(shutdown, conf, provider, vpnClient, underlayDialer.DialContext, fail); err != nil {
		log.Printf("Startup failed: %v", err)
		return 1
	}

	if shutdown.Err() == nil && hooks.NotifyReady != nil {
		var status func() string
		if reporter, ok := vpnClient.(interface{ TunnelStatus() string }); ok {
			status = reporter.TunnelStatus
		}
		if err := hooks.NotifyReady(status); err != nil {
			log.Printf("Startup terminal disconnected: %v", err)
			fail(err)
		}
	}
	if runtime.GOOS == "windows" {
		done := make(chan os.Signal, 1)
		winquit.SimulateSigTermOnQuit(done)
		select {
		case <-done:
		case <-shutdown.Done():
		}
	} else {
		<-shutdown.Done()
	}

	if cause := context.Cause(shutdown); cause != nil && cause != context.Canceled {
		log.Printf("Stopping sconnect: %v", cause)
		return 1
	}
	return 0
}
