package app

import (
	"context"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/containers/winquit/pkg/winquit"
	"github.com/hazicy/sangfor-connect/client/authchallenge"
	"github.com/hazicy/sangfor-connect/internal/config"
	"github.com/hazicy/sangfor-connect/internal/diagnostics"
	"github.com/hazicy/sangfor-connect/internal/hook"
	"github.com/hazicy/sangfor-connect/internal/keylog"
	"github.com/hazicy/sangfor-connect/internal/log"
	"github.com/hazicy/sangfor-connect/internal/underlay"
)

// Hooks connects the app runner to CLI/daemon lifecycle callbacks.
type Hooks struct {
	Version     string
	Challenge   authchallenge.Handler
	Stop        <-chan struct{}
	NotifyReady func(diagnostics.Collect) error
	Complete    func(string)
}

// Run starts the VPN client, network stack, and local proxy services, blocking
// until shutdown. It returns the desired process exit code.
func Run(conf config.Config, hooks Hooks) (code int) {
	log.Init()
	log.Infof("Starting sconnect %s", hooks.Version)
	if conf.DebugDump {
		log.EnableDebug()
	}
	if conf.TUNMode {
		if err := hook.CheckTUN(); err != nil {
			log.Errorf("TUN setup failed: %v", err)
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
		log.Errorf("Create underlay dialer: %v", underlayErr)
		return 1
	}
	tlsKeyLogWriter, tlsKeyLogErr := keylog.Open(conf.DebugTLSLogFile)
	if tlsKeyLogErr != nil {
		_ = underlayDialer.Close()
		log.Errorf("Create TLS key log: %v", tlsKeyLogErr)
		return 1
	}
	if conf.DebugPCAPFile != "" {
		log.Infof("VPN underlay PCAP capture enabled: %s", conf.DebugPCAPFile)
	}
	if conf.DebugTLSLogFile != "" {
		log.Infof("TLS key logging enabled: %s", conf.DebugTLSLogFile)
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
		log.Errorf("VPN protocol error: %v", err)
		return 1
	}

	meter := &underlay.Meter{Dialer: underlayDialer}
	vpnClient, handle, err := provider.Connect(shutdown, &conf, ConnectDeps{
		OnFailure:       fail,
		Challenge:       hooks.Challenge,
		UnderlayDialer:  meter,
		TLSKeyLogWriter: tlsKeyLogWriter,
	})
	defer func() {
		cancelShutdown()
		errs := hook.ExecTerminalFunc(context.Background())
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
	hook.RegisterTerminalFunc("CloseUnderlayDialer", func(ctx context.Context) error {
		return underlayDialer.Close()
	})
	if tlsKeyLogWriter != nil {
		hook.RegisterTerminalFunc("CloseTLSKeyLog", func(ctx context.Context) error {
			return tlsKeyLogWriter.Close()
		})
	}

	if err != nil {
		log.Errorf("VPN client setup error: %s", err)
		return 1
	}
	log.Info("VPN client started")
	hook.RegisterTerminalFunc("CloseVPNClient", func(context.Context) error { vpnClient.Close(); return nil })
	var probes networkProbes
	if err := startNetwork(shutdown, conf, provider, vpnClient, underlayDialer.DialContext, fail, &probes); err != nil {
		log.Errorf("Startup failed: %v", err)
		return 1
	}

	if shutdown.Err() == nil && hooks.NotifyReady != nil {
		status := probes.collector(vpnClient, meter, conf.TCPTunnelMode)
		if err := hooks.NotifyReady(status); err != nil {
			log.Warnf("Startup terminal disconnected: %v", err)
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
		log.Errorf("Stopping sconnect: %v", cause)
		return 1
	}
	return 0
}
