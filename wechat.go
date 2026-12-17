// 微信网页授权接口客户端。access_token 与 secret 只在本层出现，绝不返回给浏览器。
package main

import (
        "context"
        "encoding/json"
        "fmt"
        "io"
        "net/http"
        "net/url"
        "time"
)

type WechatClient struct {
        HTTP *http.Client
}

func NewWechatClient() *WechatClient {
        return &WechatClient{
                HTTP: &http.Client{Timeout: 10 * time.Second},
        }
}

type accessTokenResp struct {
        AccessToken string `json:"access_token"`
        ExpiresIn   int    `json:"expires_in"`
        RefreshTok  string `json:"refresh_token"`
        OpenID      string `json:"openid"`
        Scope       string `json:"scope"`
        ErrCode     int    `json:"errcode"`
        ErrMsg      string `json:"errmsg"`
}

type userInfoResp struct {
        OpenID    string   `json:"openid"`
        Nickname  string   `json:"nickname"`
        Sex       int      `json:"sex"`
        Province  string   `json:"province"`
        City      string   `json:"city"`
        Country   string   `json:"country"`
        HeadImg   string   `json:"headimgurl"`
        Privilege []string `json:"privilege"`
        UnionID   string   `json:"unionid"`
        ErrCode   int      `json:"errcode"`
        ErrMsg    string   `json:"errmsg"`
}

// BuildAuthorizeURL 生成微信授权跳转地址。redirect_uri 固定为服务端配置的代理回调地址，
// state 为服务端签发的加密 target（AES-256-GCM，见 seal.go）：客户端无信息可读、不可伪造。
func (c *WechatClient) BuildAuthorizeURL(cfg *Config, state string) string {
        q := url.Values{}
        q.Set("appid", cfg.AppID)
        q.Set("redirect_uri", cfg.RedirectURI) // 对外只暴露代理自己的回调地址
        q.Set("response_type", "code")
        q.Set("scope", cfg.Scope)
        q.Set("state", state)
        return "https://open.weixin.qq.com/connect/oauth2/authorize?" + q.Encode() + "#wechat_redirect"
}

// ExchangeCode 用授权码换取 openid / access_token（secret 在此处使用，不出服务器）。
func (c *WechatClient) ExchangeCode(ctx context.Context, cfg *Config, code string) (*accessTokenResp, error) {
        q := url.Values{}
        q.Set("appid", cfg.AppID)
        q.Set("secret", cfg.AppSecret)
        q.Set("code", code)
        q.Set("grant_type", "authorization_code")
        api := "https://api.weixin.qq.com/sns/oauth2/access_token?" + q.Encode()

        var resp accessTokenResp
        if err := c.getJSON(ctx, api, &resp); err != nil {
                return nil, err
        }
        if resp.ErrCode != 0 {
                return nil, fmt.Errorf("微信换取 access_token 失败: errcode=%d errmsg=%s", resp.ErrCode, resp.ErrMsg)
        }
        return &resp, nil
}

// GetUserInfo 在 scope=snsapi_userinfo 时拉取用户资料。
func (c *WechatClient) GetUserInfo(ctx context.Context, accessToken, openID string) (*userInfoResp, error) {
        q := url.Values{}
        q.Set("access_token", accessToken)
        q.Set("openid", openID)
        q.Set("lang", "zh_CN")
        api := "https://api.weixin.qq.com/sns/userinfo?" + q.Encode()

        var resp userInfoResp
        if err := c.getJSON(ctx, api, &resp); err != nil {
                return nil, err
        }
        if resp.ErrCode != 0 {
                return nil, fmt.Errorf("微信获取用户信息失败: errcode=%d errmsg=%s", resp.ErrCode, resp.ErrMsg)
        }
        return &resp, nil
}

func (c *WechatClient) getJSON(ctx context.Context, api string, out any) error {
        req, err := http.NewRequestWithContext(ctx, http.MethodGet, api, nil)
        if err != nil {
                return err
        }
        resp, err := c.HTTP.Do(req)
        if err != nil {
                return fmt.Errorf("请求微信接口失败: %w", err)
        }
        defer resp.Body.Close()
        if resp.StatusCode != http.StatusOK {
                return fmt.Errorf("微信接口返回非 200: %d", resp.StatusCode)
        }
        body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
        if err != nil {
                return fmt.Errorf("读取微信响应失败: %w", err)
        }
        if err := json.Unmarshal(body, out); err != nil {
                return fmt.Errorf("解析微信响应失败: %w", err)
        }
        return nil
}