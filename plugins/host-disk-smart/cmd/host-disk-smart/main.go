package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/redact"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/runner"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/server"
	"github.com/brideck/brideck-plugins/plugins/host-disk-smart/internal/sshops"
)

const (
	maxStdinBytes  = 2 << 20 // 2 MiB
	commandTimeout = 27 * time.Second
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("host-disk-smart", flag.ContinueOnError)
	fs.SetOutput(stderr)

	mode := fs.String("mode", "command", "execution mode: command or http")
	listen := fs.String("listen", "127.0.0.1:19185", "listen address in http mode")
	token := fs.String("token", "", "shared auth token for X-BriDeck-Plugin-Token in http mode (falls back to HOST_DISK_SMART_TOKEN)")
	showVersion := fs.Bool("version", false, "print version and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *showVersion {
		fmt.Fprintf(stdout, "%s %s\n", runner.PluginID, runner.PluginVersion)
		return 0
	}

	r := &runner.Runner{
		Operator:    sshops.NewOperator(),
		DefaultAPI:  strings.TrimSpace(os.Getenv("BRIDECK_PLUGIN_API")),
		DefaultAuth: strings.TrimSpace(os.Getenv("BRIDECK_PLUGIN_TOKEN")),
	}

	switch strings.ToLower(strings.TrimSpace(*mode)) {
	case "command":
		return runCommand(r, stdin, stdout, stderr)
	case "http":
		authToken := strings.TrimSpace(*token)
		if authToken == "" {
			authToken = strings.TrimSpace(os.Getenv("HOST_DISK_SMART_TOKEN"))
		}
		if authToken == "" {
			fmt.Fprintln(stderr, "http mode requires a non-empty inbound auth token via --token or HOST_DISK_SMART_TOKEN (fail-closed)")
			return 2
		}
		return runHTTP(r, *listen, authToken, stderr)
	default:
		fmt.Fprintf(stderr, "unsupported mode %q (expected command or http)\n", *mode)
		return 2
	}
}

func runCommand(r *runner.Runner, stdin io.Reader, stdout, stderr io.Writer) int {
	data, err := io.ReadAll(io.LimitReader(stdin, maxStdinBytes+1))
	if err != nil {
		emitResult(stdout, runner.RunResult{
			Status:  "error",
			Summary: "读取 stdin 失败：" + redact.Sanitize(err.Error(), r.DefaultAuth),
		})
		return 1
	}
	if len(data) > maxStdinBytes {
		emitResult(stdout, runner.RunResult{
			Status:  "error",
			Summary: "输入载荷超过 2 MiB 上限",
		})
		return 1
	}

	var req runner.RunRequest
	if len(strings.TrimSpace(string(data))) > 0 {
		if err := json.Unmarshal(data, &req); err != nil {
			emitResult(stdout, runner.RunResult{
				Status:  "error",
				Summary: "输入 JSON 解析失败：" + redact.Sanitize(err.Error(), r.DefaultAuth),
			})
			return 1
		}
	}

	if req.Trigger == "" {
		req.Trigger = strings.TrimSpace(os.Getenv("BRIDECK_PLUGIN_TRIGGER"))
	}
	if !req.DryRun && strings.EqualFold(strings.TrimSpace(os.Getenv("BRIDECK_PLUGIN_DRY_RUN")), "true") {
		req.DryRun = true
	}
	if req.Trigger == "" {
		if req.DryRun {
			req.Trigger = "dry_run"
		} else {
			req.Trigger = "manual"
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()

	res := r.Execute(ctx, req)
	emitResult(stdout, res)
	if res.Status == "error" {
		fmt.Fprintln(stderr, redact.Sanitize(res.Summary, r.DefaultAuth, req.APIToken))
		return 1
	}
	return 0
}

func runHTTP(r *runner.Runner, listenAddr, authToken string, stderr io.Writer) int {
	srv := &server.Server{
		Runner: r,
		Token:  authToken,
	}
	httpSrv := srv.NewHTTPServer(listenAddr)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		fmt.Fprintf(stderr, "%s %s listening on %s (auth=%t)\n", runner.PluginID, runner.PluginVersion, listenAddr, authToken != "")
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		<-errCh
		return 0
	case err := <-errCh:
		if err != nil {
			fmt.Fprintf(stderr, "http server error: %s\n", redact.Sanitize(err.Error(), authToken, r.DefaultAuth))
			return 1
		}
		return 0
	}
}

func emitResult(w io.Writer, res runner.RunResult) {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(res)
}
