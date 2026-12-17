// HTTP 端点：POST /auth/wechat/login -> 校验 target 并返回加密 state 的授权跳转地址；
// GET /auth/wechat/callback -> 微信协议固定的回调（解密 state 得到 target，签发加密 ticket）。
// 代理只负责签发票据；login_ticket 由业务服务端用共享的 secret_key 本地解密（见 README"票据格式"）。
// 全流程无状态：state 与 ticket 均为 AES-256-GCM 密文，不需要任何存储。
package main

import (
        "encoding/json"
        "errors"
        "io"
        "net/http"
        "net/url"
        "strings"
        "time"
)

var errInvalidTarget = errors.New("target 必须是合法的 https 绝对地址")

type Server struct {
        cfg    *Config
        wx     *WechatClient
        sealer *sealer // 加密 state（授权会话）与 ticket（登录票据）
}

func NewServer(cfg *Config) *Server {
        return &Server{
                cfg:    cfg,
                wx:     NewWechatClient(),
                sealer: newSealer(cfg.SecretKey),
        }
}

// validateTarget 校验回跳地址必须是合法的 https 绝对地址。
// 比 RedirectURI 配置更严格：login_ticket 挂在 target 的 URL 上回跳，明文 http 会泄露票据。
func (s *Server) validateTarget(target string) (*url.URL, error) {
        u, err := url.Parse(target)
        if err != nil || u.Scheme != "https" || u.Host == "" {
                return nil, errInvalidTarget
        }
        return u, nil
}

// allowedTarget 域名闸门：allowed_domains 未配置时放行任意 https；
// 配置了则要求 target 主机等于或属于某域名子域（不区分大小写）。
func (s *Server) allowedTarget(target string) bool {
        if len(s.cfg.AllowedDomains) == 0 {
                return true
        }
        u, err := url.Parse(target)
        if err != nil || u.Host == "" {
                return false
        }
        host := strings.ToLower(u.Hostname())
        for _, d := range s.cfg.AllowedDomains {
                d = strings.ToLower(strings.TrimSpace(d))
                if d == "" {
                        continue
                }
                if host == d || strings.HasSuffix(host, "."+d) {
                        return true
                }
        }
        return false
}

// handleLogin 业务入口（POST）：POST /auth/wechat/login，请求体 {"target":"https://app.example.com/xxx"}
// target 经校验（https + 可选域名闸门）后加密为 state，浏览器与微信回调全程只见密文。
type loginRequest struct {
        Target string `json:"target"`
}

type loginResponse struct {
        AuthorizeURL string `json:"authorize_url"`
        ExpiresIn    int    `json:"expires_in"` // 授权会话有效秒数
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
        var req loginRequest
        if err := decodeJSON(r, &req); err != nil || req.Target == "" {
                httpError(w, http.StatusBadRequest, "请求体需为 JSON 且包含 target 字段")
                return
        }
        if _, err := s.validateTarget(req.Target); err != nil {
                httpError(w, http.StatusBadRequest, err.Error())
                return
        }
        if !s.allowedTarget(req.Target) {
                httpError(w, http.StatusForbidden, "target 域名不在允许列表内")
                return
        }

        state, err := s.sealer.seal(req.Target, s.cfg.StateTTL)
        if err != nil {
                httpError(w, http.StatusInternalServerError, "服务器内部错误")
                return
        }

        writeJSON(w, http.StatusOK, loginResponse{
                AuthorizeURL: s.wx.BuildAuthorizeURL(s.cfg, state),
                ExpiresIn:    int(s.cfg.StateTTL.Seconds()),
        })
}

// handleCallback 微信授权后的回调（GET，协议固定）：
// 解密 state -> 换 code -> （可选）拉用户信息 -> 用户信息加密为 ticket -> 跳回 target。
func (s *Server) handleCallback(w http.ResponseWriter, r *http.Request) {
        code := r.URL.Query().Get("code")
        state := r.URL.Query().Get("state")
        wxErr := r.URL.Query().Get("errmsg") // 用户拒绝授权等

        if state == "" {
                httpError(w, http.StatusBadRequest, "缺少 state")
                return
        }
        // 解密 state：失败即非本服务签发/被篡改/已过期
        targetStr, err := s.sealer.open(state, time.Now())
        if err != nil {
                httpError(w, http.StatusBadRequest, err.Error())
                return
        }

        target, err := s.validateTarget(targetStr)
        if err != nil {
                httpError(w, http.StatusBadRequest, "target 不被允许")
                return
        }

        fail := func(reason string) {
                redirectWithParams(w, r, target, map[string]string{"auth_error": reason})
        }

        if wxErr != "" || code == "" {
                fail("user_denied_or_no_code")
                return
        }

        tokenResp, err := s.wx.ExchangeCode(r.Context(), s.cfg, code)
        if err != nil {
                fail("exchange_failed")
                return
        }

        td := TicketData{OpenID: tokenResp.OpenID}
        if s.cfg.Scope == "snsapi_userinfo" {
                ui, err := s.wx.GetUserInfo(r.Context(), tokenResp.AccessToken, tokenResp.OpenID)
                if err == nil { // 用户资料拉取失败不阻断登录
                        td.Nickname = ui.Nickname
                        td.HeadImg = ui.HeadImg
                }
        }

        ticket, err := s.sealer.sealTicket(td, s.cfg.TicketTTL)
        if err != nil {
                fail("ticket_error")
                return
        }

        redirectWithParams(w, r, target, map[string]string{"login_ticket": ticket})
}

func handleHealth(w http.ResponseWriter, _ *http.Request) {
        writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

// redirectWithParams 把授权结果参数追加到 target 后跳回。
func redirectWithParams(w http.ResponseWriter, r *http.Request, target *url.URL, params map[string]string) {
        q := target.Query()
        for k, v := range params {
                q.Set(k, v)
        }
        target.RawQuery = q.Encode()
        http.Redirect(w, r, target.String(), http.StatusFound)
}

// decodeJSON 读取并解析 JSON 请求体（限制 64KB，防滥用）。
func decodeJSON(r *http.Request, out any) error {
        if r.Body == nil {
                return errors.New("缺少请求体")
        }
        dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
        return dec.Decode(out)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
        w.Header().Set("Content-Type", "application/json; charset=utf-8")
        w.WriteHeader(status)
        _ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, status int, msg string) {
        writeJSON(w, status, map[string]any{"error": msg})
}