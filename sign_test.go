package main

import (
        "crypto/aes"
        "crypto/cipher"
        "crypto/sha256"
        "encoding/base64"
        "encoding/hex"
        "encoding/json"
        "errors"
        "net/http"
        "net/http/httptest"
        "os"
        "strings"
        "testing"
        "time"
)

func TestSealerRoundtrip(t *testing.T) {
        s := newSealer("my-secret-phrase")
        target := "https://app.example.com/auth/callback?foo=1"

        state, err := s.seal(target, time.Minute)
        if err != nil {
                t.Fatalf("seal 失败: %v", err)
        }
        if state == "" || strings.ContainsAny(state, "+/=") {
                t.Fatalf("state 应为 URL 安全的 base64: %q", state)
        }
        got, err := s.open(state, time.Now())
        if err != nil || got != target {
                t.Fatalf("open 应还原 target: got=%q err=%v", got, err)
        }

        // 同一密钥不同短语派生的实例不应解开
        if _, err := newSealer("other-secret").open(state, time.Now()); err == nil {
                t.Fatal("不同密钥应解密失败")
        }

        // 篡改密文应失败
        mutated := []rune(state)
        mutated[10] ^= 'a'
        if _, err := s.open(string(mutated), time.Now()); err == nil {
                t.Fatal("篡改后的 state 应解密失败")
        }

        // 过期应失败
        expired, _ := s.seal(target, -time.Minute)
        if _, err := s.open(expired, time.Now()); err == nil {
                t.Fatal("过期 state 应解密失败")
        }

        // 64 位 hex 密钥直接解码（不派生），与 SHA-256(短语) 不同
        hexKey := strings.Repeat("ab", 32)
        hs := newSealer(hexKey)
        hstate, _ := hs.seal(target, time.Minute)
        if got, err := hs.open(hstate, time.Now()); err != nil || got != target {
                t.Fatalf("hex 密钥 roundtrip 失败: got=%q err=%v", got, err)
        }
}

func TestSealerTicket(t *testing.T) {
        s := newSealer("my-secret-phrase")
        td := TicketData{OpenID: "o6_bmjsd123", Nickname: "张三", HeadImg: "https://wx.qlogo.cn/1.png"}

        ticket, err := s.sealTicket(td, time.Minute)
        if err != nil {
                t.Fatalf("sealTicket 失败: %v", err)
        }
        got, err := s.openTicket(ticket, time.Now())
        if err != nil {
                t.Fatalf("openTicket 失败: %v", err)
        }
        if got.OpenID != td.OpenID || got.Nickname != td.Nickname || got.HeadImg != td.HeadImg {
                t.Fatalf("票据内容不符: %+v", got)
        }

        // 过期应失败
        expired, _ := s.sealTicket(td, -time.Minute)
        if _, err := s.openTicket(expired, time.Now()); err == nil {
                t.Fatal("过期 ticket 应解密失败")
        }

        // 篡改应失败
        mutated := []rune(ticket)
        mutated[5] ^= 'a'
        if _, err := s.openTicket(string(mutated), time.Now()); err == nil {
                t.Fatal("篡改后的 ticket 应解密失败")
        }

        // 不同密钥应失败
        if _, err := newSealer("other").openTicket(ticket, time.Now()); err == nil {
                t.Fatal("不同密钥的 ticket 应解密失败")
        }

        // state 与 ticket 格式互不通用（防止一种密文被当作另一种使用）
        st, _ := s.seal("https://app.example.com/cb", time.Minute)
        if _, err := s.openTicket(st, time.Now()); err == nil {
                t.Fatal("state 不应能当作 ticket 解开")
        }
        if _, err := s.open(ticket, time.Now()); err == nil {
                t.Fatal("ticket 不应能当作 state 解开")
        }
}

func TestLoginTargetValidation(t *testing.T) {
        base := func() *Config {
                return &Config{
                        AppID:       "wx123",
                        AppSecret:   "secret",
                        RedirectURI: "https://auth.example.com/auth/wechat/callback",
                        Scope:       "snsapi_base",
                        StateTTL:    time.Minute,
                        TicketTTL:   time.Minute,
                        SecretKey:   "test-key",
                }
        }

        login := func(cfg *Config, body string) *httptest.ResponseRecorder {
                srv := NewServer(cfg)
                w := httptest.NewRecorder()
                srv.handleLogin(w, httptest.NewRequest(http.MethodPost, "/auth/wechat/login", strings.NewReader(body)))
                return w
        }

        cfg := base()
        // 空 target / 非 https / 非绝对地址 → 400
        for _, bad := range []string{
                `{"target":""}`,
                `{"target":"http://app.example.com/cb"}`,
                `{"target":"javascript:alert(1)"}`,
                `{"target":"/relative"}`,
                `{}`,
        } {
                if w := login(cfg, bad); w.Code != http.StatusBadRequest {
                        t.Fatalf("非法 target 应 400: %s → %d", bad, w.Code)
                }
        }

        // 未配置 allowed_domains：任意 https 放行
        w := login(cfg, `{"target":"https://app.example.com/cb"}`)
        if w.Code != http.StatusOK {
                t.Fatalf("合法 target 应 200: %d %s", w.Code, w.Body.String())
        }
        if !strings.Contains(w.Body.String(), `"authorize_url":"https://open.weixin.qq.com/connect/oauth2/authorize?`) {
                t.Fatalf("应返回微信授权地址: %s", w.Body.String())
        }
        if !strings.Contains(w.Body.String(), "state=") {
                t.Fatal("授权地址应包含加密 state")
        }

        // 配置 allowed_domains：子域放行、外部域名拒绝
        cfg.AllowedDomains = []string{"example.com"}
        if w := login(cfg, `{"target":"https://a.example.com/cb"}`); w.Code != http.StatusOK {
                t.Fatalf("允许域名的子域应 200: %d", w.Code)
        }
        if w := login(cfg, `{"target":"https://evil.com/cb"}`); w.Code != http.StatusForbidden {
                t.Fatalf("非允许域名应 403: %d", w.Code)
        }
        if w := login(cfg, `{"target":"https://notexample.com/cb"}`); w.Code != http.StatusForbidden {
                t.Fatalf("后缀匹配误报（notexample.com）应 403: %d", w.Code)
        }
}

// ticketDecryptDemo 复刻 README"票据格式与解密"章节给业务服务端的独立解密实现，
// 仅用标准库，不 import 本项目其他文件——保证业务端按文档写出的代码真的能解开代理签的票。
func ticketDecryptDemo(secret, ticket string, now time.Time) (openid, nickname, headimg string, err error) {
        var key [32]byte
        if decoded, derr := hex.DecodeString(secret); derr == nil && len(decoded) == 32 {
                copy(key[:], decoded)
        } else {
                key = sha256.Sum256([]byte(secret))
        }
        block, derr := aes.NewCipher(key[:])
        if derr != nil {
                return "", "", "", derr
        }
        gcm, derr := cipher.NewGCM(block)
        if derr != nil {
                return "", "", "", derr
        }
        raw, derr := base64.RawURLEncoding.DecodeString(ticket)
        if derr != nil || len(raw) < gcm.NonceSize()+1 {
                return "", "", "", errors.New("ticket 格式非法")
        }
        plain, derr := gcm.Open(nil, raw[:gcm.NonceSize()], raw[gcm.NonceSize():], nil)
        if derr != nil {
                return "", "", "", errors.New("ticket 无效或已被篡改")
        }
        var td struct {
                O string `json:"o"` // openid
                N string `json:"n"` // nickname
                H string `json:"h"` // headimg
                E int64  `json:"e"` // 过期 Unix 秒
        }
        if derr := json.Unmarshal(plain, &td); derr != nil || td.O == "" {
                return "", "", "", errors.New("ticket 内容非法")
        }
        if now.Unix() > td.E {
                return "", "", "", errors.New("ticket 已过期")
        }
        return td.O, td.N, td.H, nil
}

func TestTicketDecryptDocumentedFormat(t *testing.T) {
        now := time.Now()
        // 代理侧签发（短语密钥）
        proxy := newSealer("my-secret-phrase")
        ticket, err := proxy.sealTicket(TicketData{
                OpenID: "openid-1", Nickname: "张三", HeadImg: "https://wx.qlogo.cn/1.png",
        }, 2*time.Minute)
        if err != nil {
                t.Fatalf("签发票据失败: %v", err)
        }

        // 业务侧按文档格式本地解密（无需调用代理）
        openid, nickname, headimg, err := ticketDecryptDemo("my-secret-phrase", ticket, now)
        if err != nil {
                t.Fatalf("业务侧解密失败: %v", err)
        }
        if openid != "openid-1" || nickname != "张三" || headimg != "https://wx.qlogo.cn/1.png" {
                t.Fatalf("解密内容不符: %s %s %s", openid, nickname, headimg)
        }

        // 64 位 hex 密钥同样要能解开（两种密钥派生方式都必须与文档一致）
        hexKey := strings.Repeat("ab", 32)
        hs := newSealer(hexKey)
        hticket, _ := hs.sealTicket(TicketData{OpenID: "openid-2"}, time.Minute)
        if openid, _, _, err := ticketDecryptDemo(hexKey, hticket, now); err != nil || openid != "openid-2" {
                t.Fatalf("hex 密钥票据解密失败: openid=%q err=%v", openid, err)
        }

        // 过期应失败
        expired, _ := proxy.sealTicket(TicketData{OpenID: "openid-1"}, -time.Minute)
        if _, _, _, err := ticketDecryptDemo("my-secret-phrase", expired, now); err == nil {
                t.Fatal("过期 ticket 应解密失败")
        }

        // 篡改应失败
        mutated := []rune(ticket)
        mutated[5] ^= 'a'
        if _, _, _, err := ticketDecryptDemo("my-secret-phrase", string(mutated), now); err == nil {
                t.Fatal("篡改后的 ticket 应解密失败")
        }

        // 密钥不一致应失败
        if _, _, _, err := ticketDecryptDemo("other-secret", ticket, now); err == nil {
                t.Fatal("不同密钥的 ticket 应解密失败")
        }

        // state 不应能当作 ticket 解开
        st, _ := proxy.seal("https://app.example.com/cb", time.Minute)
        if _, _, _, err := ticketDecryptDemo("my-secret-phrase", st, now); err == nil {
                t.Fatal("state 不应能当作 ticket 解开")
        }
}

func TestLoadConfigFromFile(t *testing.T) {
        dir := t.TempDir()
        path := dir + "/config.json"

        // 合法配置
        content := `{
          "wechat": {
            "app_id": "wx123",
            "app_secret": "secret",
            "redirect_uri": "https://auth.example.com/auth/wechat/callback",
            "scope": "snsapi_userinfo"
          },
          "listen_addr": ":9090",
          "secret_key": "test-key-123",
          "allowed_domains": ["example.com"]
        }`
        if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        cfg, err := LoadConfigFromFile(path)
        if err != nil {
                t.Fatalf("加载配置文件失败: %v", err)
        }
        if cfg.AppID != "wx123" || cfg.Scope != "snsapi_userinfo" || cfg.ListenAddr != ":9090" ||
                cfg.SecretKey != "test-key-123" || len(cfg.AllowedDomains) != 1 || cfg.AllowedDomains[0] != "example.com" ||
                cfg.StateTTL != 10*time.Minute || cfg.TicketTTL != 2*time.Minute {
                t.Fatalf("配置内容不符: %+v", cfg)
        }

        // 畸形 JSON
        if err := os.WriteFile(path, []byte("{bad json"), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        if _, err := LoadConfigFromFile(path); err == nil {
                t.Fatal("畸形 JSON 应加载失败")
        }

        // 缺少必填项
        if err := os.WriteFile(path, []byte(`{"wechat":{"app_id":"wx123"}}`), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        if _, err := LoadConfigFromFile(path); err == nil {
                t.Fatal("缺少必填项应加载失败")
        }

        // 非法 allowed_domains（含协议）
        if err := os.WriteFile(path, []byte(`{
          "wechat":{"app_id":"wx123","app_secret":"s","redirect_uri":"https://auth.example.com/cb"},
          "secret_key":"k",
          "allowed_domains":["javascript:alert(1)"]
        }`), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        if _, err := LoadConfigFromFile(path); err == nil {
                t.Fatal("非法 allowed_domains 应加载失败")
        }
}

func TestLoadConfigFromYAML(t *testing.T) {
        dir := t.TempDir()

        // 合法 YAML
        path := dir + "/config.yaml"
        content := `wechat:
  app_id: wx123
  app_secret: secret
  redirect_uri: https://auth.example.com/auth/wechat/callback
  scope: snsapi_userinfo
listen_addr: ":9090"
secret_key: test-key-123
allowed_domains:
  - example.com
  - demo.org
`
        if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        cfg, err := LoadConfigFromFile(path)
        if err != nil {
                t.Fatalf("加载 YAML 配置失败: %v", err)
        }
        if cfg.AppID != "wx123" || cfg.Scope != "snsapi_userinfo" || cfg.ListenAddr != ":9090" ||
                cfg.SecretKey != "test-key-123" || len(cfg.AllowedDomains) != 2 ||
                cfg.AllowedDomains[0] != "example.com" || cfg.AllowedDomains[1] != "demo.org" {
                t.Fatalf("YAML 配置内容不符: %+v", cfg)
        }

        // .yml 扩展名同样支持
        path2 := dir + "/config.yml"
        if err := os.WriteFile(path2, []byte(content), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        if _, err := LoadConfigFromFile(path2); err != nil {
                t.Fatalf(".yml 扩展名应被支持: %v", err)
        }

        // 畸形 YAML
        if err := os.WriteFile(path, []byte("wechat: [unclosed"), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        if _, err := LoadConfigFromFile(path); err == nil {
                t.Fatal("畸形 YAML 应加载失败")
        }

        // 不支持的扩展名
        if err := os.WriteFile(dir+"/config.toml", []byte("x=1"), 0o600); err != nil {
                t.Fatalf("写临时配置失败: %v", err)
        }
        if _, err := LoadConfigFromFile(dir + "/config.toml"); err == nil {
                t.Fatal("不支持的扩展名应加载失败")
        }
}

func TestValidateTarget(t *testing.T) {
        s := NewServer(&Config{SecretKey: "k"})

        if _, err := s.validateTarget("https://app.example.com/ok"); err != nil {
                t.Fatalf("合法地址应通过: %v", err)
        }
        if _, err := s.validateTarget("http://app.example.com/cb"); err == nil {
                t.Fatal("http 应被拒绝（ticket 挂 URL 回跳会泄露）")
        }
        if _, err := s.validateTarget("javascript:alert(1)"); err == nil {
                t.Fatal("非 https 协议应被拒绝")
        }
        if _, err := s.validateTarget("/relative/path"); err == nil {
                t.Fatal("相对路径应被拒绝")
        }
}