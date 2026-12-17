# 配置加载：支持两种方式——
#  1. 配置文件（推荐）：./wx-auth-proxy -config config.yaml
#     按扩展名自动识别格式：.yaml/.yml → YAML，.json → JSON
#  2. 环境变量：不指定 -config 时按环境变量加载（兼容原有部署方式）
#
# 两种方式最终走同一套校验（validateConfig），缺关键项直接报错，避免带病启动。
# 无外部存储：state 与 ticket 均为加密密文，不再需要 Redis 等任何数据库。
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

type Config struct {
	AppID       string // 微信 appid
	AppSecret   string // 微信 app_secret，只存在于服务端
	RedirectURI string // 对外完整回调地址，固定指向本服务
	Scope       string // snsapi_base 或 snsapi_userinfo

	ListenAddr     string        // 监听地址，如 :8080
	StateTTL       time.Duration // 授权会话有效期（加密 state 内的过期时间）
	TicketTTL      time.Duration // 登录票据有效期（加密 ticket 内的过期时间）
	SecretKey      string        // 加密 state/ticket 的密钥：64 位 hex（openssl rand -hex 32）或任意短语（内部 SHA-256 派生）
	AllowedDomains []string      // 允许的 target 域名后缀（含子域）；空 = 允许任意 https
}

// FileConfig 配置文件结构。字段名小写下划线风格，JSON/YAML 通用
//（YAML 先解析为通用 map，再经 JSON 标签解码，见 LoadConfigFromFile）。
type FileConfig struct {
	Wechat struct {
		AppID       string `json:"app_id"`
		AppSecret   string `json:"app_secret"`
		RedirectURI string `json:"redirect_uri"`
		Scope       string `json:"scope"`
	} `json:"wechat"`
	ListenAddr     string   `json:"listen_addr"`
	SecretKey      string   `json:"secret_key"`
	AllowedDomains []string `json:"allowed_domains"`
}

// LoadConfigFromFile 从配置文件加载，按扩展名识别格式：.yaml/.yml/.json。
func LoadConfigFromFile(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("读取配置文件失败: %w", err)
	}

	var fc FileConfig
	switch strings.ToLower(filepath.Ext(path)) {
	case ".json":
		if err := json.Unmarshal(raw, &fc); err != nil {
			return nil, fmt.Errorf("解析 JSON 配置失败（请检查格式）: %w", err)
		}
	case ".yaml", ".yml":
		// YAML → 通用 map → JSON 标签解码，FileConfig 只需维护一份字段定义
		var m map[string]any
		if err := yaml.Unmarshal(raw, &m); err != nil {
			return nil, fmt.Errorf("解析 YAML 配置失败（请检查格式）: %w", err)
		}
		bridge, err := json.Marshal(m)
		if err != nil {
			return nil, fmt.Errorf("转换 YAML 配置失败: %w", err)
		}
		if err := json.Unmarshal(bridge, &fc); err != nil {
			return nil, fmt.Errorf("解析 YAML 配置失败（字段不匹配）: %w", err)
		}
	default:
		return nil, fmt.Errorf("不支持的配置文件格式 %q（仅支持 .yaml/.yml/.json）", filepath.Ext(path))
	}

	cfg := &Config{
		AppID:          strings.TrimSpace(fc.Wechat.AppID),
		AppSecret:      strings.TrimSpace(fc.Wechat.AppSecret),
		RedirectURI:    strings.TrimSpace(fc.Wechat.RedirectURI),
		Scope:          strings.TrimSpace(fc.Wechat.Scope),
		ListenAddr:     strings.TrimSpace(fc.ListenAddr),
		SecretKey:      strings.TrimSpace(fc.SecretKey),
		AllowedDomains: fc.AllowedDomains,
	}
	return validateConfig(cfg)
}

// LoadConfig 从环境变量加载（兼容原有部署方式）。
func LoadConfig() (*Config, error) {
	cfg := &Config{
		AppID:       strings.TrimSpace(os.Getenv("WECHAT_APP_ID")),
		AppSecret:   strings.TrimSpace(os.Getenv("WECHAT_APP_SECRET")),
		RedirectURI: strings.TrimSpace(os.Getenv("WECHAT_REDIRECT_URI")),
		Scope:       strings.TrimSpace(os.Getenv("WECHAT_SCOPE")),
		ListenAddr:  strings.TrimSpace(os.Getenv("LISTEN_ADDR")),
		SecretKey:   strings.TrimSpace(os.Getenv("SECRET_KEY")),
	}
	if v := strings.TrimSpace(os.Getenv("ALLOWED_DOMAINS")); v != "" {
		cfg.AllowedDomains = splitDomains(v)
	}
	return validateConfig(cfg)
}

// validateConfig 两种加载方式共用的校验与默认值填充。
func validateConfig(cfg *Config) (*Config, error) {
	var missing []string
	if cfg.AppID == "" {
		missing = append(missing, "wechat.app_id / WECHAT_APP_ID")
	}
	if cfg.AppSecret == "" {
		missing = append(missing, "wechat.app_secret / WECHAT_APP_SECRET")
	}
	if cfg.RedirectURI == "" {
		missing = append(missing, "wechat.redirect_uri / WECHAT_REDIRECT_URI")
	}
	if cfg.SecretKey == "" {
		missing = append(missing, "secret_key / SECRET_KEY")
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("缺少必需配置: %s", strings.Join(missing, ", "))
	}

	if u, err := url.Parse(cfg.RedirectURI); err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("回调地址不是合法的绝对地址: %q", cfg.RedirectURI)
	}

	for _, d := range cfg.AllowedDomains {
		d = strings.TrimSpace(d)
		if strings.ContainsAny(d, ":/ \\") || d == "" {
			return nil, fmt.Errorf("allowed_domains 项应为纯域名（不含协议/路径）: %q", d)
		}
	}

	if cfg.Scope == "" {
		cfg.Scope = "snsapi_base" // 只取 openid；需要昵称头像时改为 snsapi_userinfo
	}
	if cfg.Scope != "snsapi_base" && cfg.Scope != "snsapi_userinfo" {
		return nil, fmt.Errorf("scope 只能为 snsapi_base 或 snsapi_userinfo，当前: %q", cfg.Scope)
	}

	if cfg.ListenAddr == "" {
		cfg.ListenAddr = ":8080"
	}

	// 会话/票据 TTL 默认值。票据无状态不可吊销，默认收紧到 2 分钟以压缩重放窗口
	if cfg.StateTTL == 0 {
		cfg.StateTTL = 10 * time.Minute
	}
	if cfg.TicketTTL == 0 {
		cfg.TicketTTL = 2 * time.Minute
	}
	if cfg.StateTTL < 0 || cfg.TicketTTL < 0 {
		return nil, errors.New("StateTTL / TicketTTL 不能为负")
	}
	if cfg.TicketTTL > 10*time.Minute {
		return nil, errors.New("TicketTTL 不建议超过 10 分钟（无状态票据不可吊销，过长会放大重放窗口）")
	}

	return cfg, nil
}

// splitDomains 解析环境变量 "a.com,b.org" 形式的域名列表。
func splitDomains(raw string) []string {
	var out []string
	for _, d := range strings.Split(raw, ",") {
		if d = strings.TrimSpace(d); d != "" {
			out = append(out, d)
		}
	}
	return out
}