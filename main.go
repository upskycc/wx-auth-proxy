// 微信授权代理入口。无状态设计：state 与 ticket 均为加密密文，无需 Redis 等任何存储。
package main

import (
        "context"
        "errors"
        "flag"
        "log"
        "net/http"
        "os"
        "os/signal"
        "syscall"
        "time"
)

func main() {
        // 配置来源：-config 指定文件 > 当前目录自动查找 config.yaml/yml/json > 环境变量
        configPath := flag.String("config", "", "配置文件路径（.yaml/.yml/.json）；不指定时自动查找当前目录的 config.yaml/config.yml/config.json，都没有则使用环境变量")
        flag.Parse()

        cfg, err := loadConfigAuto(*configPath)
        if err != nil {
                log.Fatalf("配置加载失败: %v", err)
        }

        srv := NewServer(cfg)

        // Go 1.22+ 支持方法+路径模式的路由，无需第三方框架。
        // 代理自身的 API 用 POST + JSON；仅微信协议强制的跳转/回调保留 GET。
        mux := http.NewServeMux()
        mux.HandleFunc("POST /auth/wechat/login", srv.handleLogin)      // 业务侧发起授权，返回 authorize_url
        mux.HandleFunc("GET /auth/wechat/callback", srv.handleCallback) // 微信 302 回调，协议固定为 GET
        mux.HandleFunc("GET /healthz", handleHealth)

        httpSrv := &http.Server{
                Addr:              cfg.ListenAddr,
                Handler:           logRequests(mux),
                ReadHeaderTimeout: 10 * time.Second,
                ReadTimeout:       30 * time.Second,
                WriteTimeout:      30 * time.Second,
                IdleTimeout:       90 * time.Second,
        }

        go func() {
                log.Printf("微信授权代理已启动，监听 %s（回调地址: %s，scope: %s，无状态加密票据）",
                        cfg.ListenAddr, cfg.RedirectURI, cfg.Scope)
                if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
                        log.Fatalf("HTTP 服务异常退出: %v", err)
                }
        }()

        // 优雅退出
        quit := make(chan os.Signal, 1)
        signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
        <-quit
        log.Println("正在关闭服务...")

        ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
        defer cancel()
        if err := httpSrv.Shutdown(ctx); err != nil {
                log.Printf("关闭服务出错: %v", err)
        }
        log.Println("已退出")
}

// loadConfigAuto 配置自动发现：显式指定 -config 时直接加载；
// 否则按 config.yaml → config.yml → config.json 的顺序在当前目录查找；
// 都不存在则退回环境变量方式。
func loadConfigAuto(path string) (*Config, error) {
        if path != "" {
                return LoadConfigFromFile(path)
        }
        for _, name := range []string{"config.yaml", "config.yml", "config.json"} {
                if _, err := os.Stat(name); err == nil {
                        log.Printf("未指定 -config，自动使用当前目录配置文件: %s", name)
                        return LoadConfigFromFile(name)
                }
        }
        log.Println("未指定 -config 且当前目录无配置文件，改用环境变量加载配置")
        return LoadConfig()
}

func logRequests(next http.Handler) http.Handler {
        return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
                start := time.Now()
                next.ServeHTTP(w, r)
                log.Printf("%s %s %s", r.Method, r.URL.Path, time.Since(start))
        })
}