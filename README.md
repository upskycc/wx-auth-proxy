# wx-auth-proxy 微信授权代理（Go）

**全流程无状态**的微信网页授权代理，唯一第三方依赖 `yaml.v3`（读配置），不需要 Redis 或任何数据库。**appid / app_secret / redirect_uri 收敛在服务端**；前端直传回跳地址 `target`，代理用 **AES-256-GCM 加密为 state**；微信回调后用户信息**加密为 login_ticket**——state 与 ticket 都是密文，只有持有 `secret_key` 的服务端能解，**不可读取、不可伪造、不可篡改**，单实例/多实例/重启/横向扩容均无需任何存储。

代理只提供两个端点：发起授权 + 微信回调。**票据的消费在业务服务端本地完成**——业务服务端与代理共享 `secret_key`，拿到 `login_ticket` 后直接本地解密出 openid（无需再调代理接口）。

## 架构与流程

```
浏览器                      代理服务(本项目)                          微信
  │                              │                                    │
  │ POST /auth/wechat/login      │                                    │
  │   body: {"target":"https://  │  校验 https + 域名闸门（可选）        │
  │    app.example.com/cb"}      │  state = AES-GCM(target+过期时间)    │
  │─────────────────────────────>│                                    │
  │  JSON {authorize_url} <──────┤                                    │
  │                              │                                    │
  │ 浏览器 GET 导航到 authorize_url ───────────────────────────────> 微信
  │  （state 密文，客户端读不到 target）                                │
  │                              │<── GET callback?code+state ────────┤ 微信
  │                              │── 解密 state → target（失败=伪造/过期）│
  │                              │── code+secret 换 access_token ────>│ 微信
  │  302 → target?login_ticket   │  ticket = AES-GCM(openid+昵称+头像+过期)│
  │   （ticket 是加密密文，        │                                    │
  │    不落任何存储）              │                                    │
  │                              │                                    │
  │ 业务服务端（与代理共享 secret_key）：                                │
  │ 前端把 ticket 原样 POST 给业务后端，后端本地解密直接得到 openid       │
  │ —— 无需再调用代理，解不出=伪造/篡改/过期                            │
```

安全设计：

| 措施 | 说明 |
|---|---|
| secret 不出服务器 | `app_secret` 仅在服务端 `ExchangeCode` 时使用，浏览器与业务 URL 中不可见 |
| state 认证加密（AES-256-GCM） | `state` = 加密(target+过期时间)，密钥只在服务端——客户端**读不到也改不了** target，伪造/篡改直接解密失败 |
| ticket 认证加密 + 本地消费 | `login_ticket` = 加密(openid/昵称/头像/过期)，**不落任何存储**；业务服务端用共享 `secret_key` 本地解密，代理不暴露任何"换用户信息"端点 |
| 无状态 | 无 Redis/DB 依赖，重启零影响，多实例只需共享 `secret_key` |
| 可选域名闸门 | `allowed_domains` 限制 target 域名后缀；**不配置则放行任意 https**（灵活模式，风险自担，见下文） |
| `redirect_uri` 固定在服务端配置 | 前端不拼接、不传递微信参数 |
| TTL 自动过期 | 授权会话 10 分钟、票据 2 分钟（票据无状态不可吊销，TTL 收紧以压缩重放窗口） |

> **加密能防什么、不能防什么**：加密保证"state 由本服务签发、未被篡改、target 不可读"。它**不能**防止"任何人调 login 接口为任意域名签发合法 state"——这正是 `allowed_domains` 闸门的作用：配置了域名白名单，未授权域名直接 403；不配置则代理接受任意 https 回跳（被当作跳板的风险由你权衡）。
>
> **无状态票据的取舍**：ticket 不落存储，因此**没有"一次性消费"**——TTL 内同一 ticket 都能解出。ticket 内容仅 openid/昵称/头像（不是登录凭证，业务方应换发自己的 session），泄露渠道主要是 URL（referer/浏览器历史），前端应立即转交业务后端并从地址栏抹除；业务后端可在解密后做幂等/去重。

## 使用流程（端到端，接入前先读这节）

### 先理清四个概念（常见误区）

| 概念 | 是什么 | 常见误解 |
|---|---|---|
| `target` | **前端页面**的 URL（授权完成后浏览器 302 落地的回调页），如 `https://app.example.com/auth/callback` | ❌ 不是后端 API 地址——回调是浏览器导航，只能落页面 |
| `state` | 代理把 target 加密后的密文，随 authorize_url 发给微信 | 客户端读不到也改不了 |
| `login_ticket` | **代理自己生成**的加密票据（内容 = openid 等），302 挂在 target 的 URL 上 | ❌ 不是微信发的——微信只给 code，openid 是代理拿 code+secret 换的 |
| `secret_key` | 代理与业务后端共享的加密密钥，业务后端靠它本地解密 ticket | 不需要调代理任何接口来"换"openid |

### 五方职责

| 角色 | 职责 | 不做什么 |
|---|---|---|
| 业务前端页面 | 发起授权（传 target）、跳转微信 | 不接触任何密钥、不解析 ticket |
| target 回调页（前端页面） | 收 `login_ticket` → **原样** POST 给业务后端 → 跳回来源页 | 不解密、不读 ticket 内容 |
| 代理（本项目） | 校验 target → 加密 state → 微信回调时 code 换 openid → 生成加密 ticket → 302 回 target | 不建用户、不存任何东西 |
| 微信 | 展示授权页 → 带 code+state 302 回代理 | 只校验 redirect_uri 域名（即代理域名） |
| 业务后端 | 用共享 `secret_key` **本地解密** ticket 得 openid → 按 openid 登录/注册 → 种自家 session | 不信任前端直接 POST 的任何 openid 明文 |

### 完整时序

```
① 用户在业务页点"微信登录"
   前端: sessionStorage 存来源页
        POST https://auth.example.com/auth/wechat/login
        body: {"target":"https://app.example.com/auth/callback"}
   代理: 校验 https/域名白名单 → state=AES-GCM(target+过期) 
        → 返回 {"authorize_url":"https://open.weixin.qq.com/..."}

② 前端: location.href = authorize_url（微信内置浏览器中）
   微信: 展示授权页，用户确认 → 302 回代理 callback?code=xxx&state=yyy

③ 代理: 解密 state 得 target（解不开=伪造/过期，400）
        用 code + app_secret 换 access_token + openid   ← openid 在此产生
        （scope=snsapi_userinfo 时再拉昵称头像）
        ticket = AES-GCM({openid,昵称,头像,过期2分钟})
        302 → https://app.example.com/auth/callback?login_ticket=ticket

④ target 回调页: 抹地址栏 ticket → POST /api/wx-login {ticket} → 业务后端

⑤ 业务后端: decryptTicket 本地解密 → openid
        → 库里查/建用户 → 种 session cookie → 响应前端

⑥ 回调页: 收到成功响应 → 跳回 sessionStorage 里的来源页，登录完成
```

### 各步失败时用户看到什么

| 失败点 | 表现 | 处理 |
|---|---|---|
| target 非 https / 不在白名单 | login 接口返回 400/403 | 前端提示，不发起跳转 |
| state 无效/过期 | 微信回调时代理直接 400（用户停在代理错误页） | 让用户回业务页重新点登录 |
| 用户拒绝授权 / 未回 code | 302 `target?auth_error=user_denied_or_no_code` | 回调页展示提示 + 重试按钮 |
| ticket 过期（>2分钟才提交） | 业务后端解密报"已过期"，返回 401 | 回调页展示"登录已过期" + 重新授权 |
| ticket 被篡改/密钥不一致 | 业务后端解密失败，返回 401 | 同上，并检查两端 secret_key 是否一致 |

### 多域名接入

微信「网页授权域名」每公众号只能配 1~3 个，多业务域名的做法就是本项目的核心用途：**授权域名只填代理的域名**，各业务域名全部借道。

- 微信只校验 `redirect_uri` 的域名（代理域名）；代理最后 302 到哪个业务域名，微信不参与——所以任意域名都回得去
- `login_ticket` 走 URL 参数跨域，无需 cookie；各业务域名的后端各配同一份 `secret_key` 本地解密
- **多域名下 `allowed_domains` 从建议配置升级为必配**：不配则任何人都能借你的代理为任意 https 域名签发授权（开放跳板）
- openid 是"用户 × 公众号"维度，与业务域名无关——同一公众号下，从任何业务域名发起授权，同一用户 openid 相同；多个业务分属不同公众号/应用时需绑开放平台用 unionid 打通

## 配置

支持两种方式（二选一），最终走同一套校验，缺关键项启动即报错：

### 方式一：配置文件（推荐，YAML / JSON 任选，可零参数启动）

程序启动时**自动查找当前目录**的 `config.yaml` → `config.yml` → `config.json`（按此顺序取第一个存在的），找到即用，**无需传参**：

```bash
cp config.yaml.example config.yaml   # 编辑后
./wx-auth-proxy                      # 直接启动，自动读取 ./config.yaml
./run.sh                             # 开发模式同样自动识别
```

也可显式指定路径（放在任意位置、或用别的文件名）：

```bash
./wx-auth-proxy -config /etc/wx-auth-proxy/config.yaml
go run . -config config.yaml
```

`config.yaml` 结构：

```yaml
wechat:
  app_id: wx1234567890abcdef
  app_secret: your-app-secret-here
  redirect_uri: https://auth.example.com/auth/wechat/callback
  scope: snsapi_base        # snsapi_base（仅 openid）/ snsapi_userinfo（含昵称头像）

listen_addr: ":8080"

secret_key: "change-me-to-a-long-random-secret"   # 必填，加密 state/ticket 的密钥

allowed_domains:            # 可选；留空 = 允许任意 https
  - example.com
  - demo.org
```

- `secret_key`（必填）：64 位 hex（`openssl rand -hex 32`）或任意强短语，内部 SHA-256 派生 AES-256 密钥；**代理与业务服务端必须一致**（业务端靠它解密 login_ticket），保密等级等同 `app_secret`；更换后所有进行中的授权与票据立即失效
- `allowed_domains`（可选）：target 域名后缀白名单（含子域）。**留空 = 允许任意 https**，生产建议配置
- `wechat.scope`：`snsapi_base`（默认，仅 openid）/ `snsapi_userinfo`（含昵称头像）

> 配置文件内含 app_secret，注意文件权限（建议 `chmod 600`）并纳入保密管理，不要提交到代码仓库。

### 方式二：环境变量（兜底）

当前目录没有任何配置文件且未指定 `-config` 时，按环境变量加载，变量名见 `.env.example`（`WECHAT_APP_ID/WECHAT_APP_SECRET/WECHAT_REDIRECT_URI/WECHAT_SCOPE/SECRET_KEY/ALLOWED_DOMAINS`）。

配置来源优先级：`-config` 显式指定 > 当前目录自动查找（config.yaml → config.yml → config.json）> 环境变量。

## 快速开始

```bash
# 1. 进入项目目录
cd wx-auth-proxy

# 2. 准备配置
cp config.yaml.example config.yaml   # 填微信凭据、secret_key、allowed_domains

# 3. 拉取依赖（首次需要联网，仅 yaml.v3 一个第三方包）
mise exec -- go mod tidy

# 4. 编译、检查、测试、运行
mise exec -- go build -o wx-auth-proxy .
mise exec -- go vet ./...
mise exec -- go test ./...        # 加密/配置加载/票据/域名校验单元测试
./wx-auth-proxy                   # 自动读取 ./config.yaml，无需传参
```

## API

> 代理只有两个端点：`POST /auth/wechat/login`（业务侧调用）与 `GET /auth/wechat/callback`（微信协议固定的回调）。
> 业务参数一律走 POST + JSON 请求体（代理 URL 上不出现任何业务参数）；
> 微信回调是协议强制的 GET 302 导航，代理只能按 GET 接收。
> 票据消费不在代理上——业务服务端本地解密 `login_ticket`，见下文"接入指南"第 3 步。

### 1. 发起授权（POST，返回跳转地址）

```
POST /auth/wechat/login
Content-Type: application/json

{"target": "https://app.example.com/auth/callback"}   ← 授权完成后要回跳的 https 地址
→ 200 {"authorize_url":"https://open.weixin.qq.com/...","expires_in":600}
```

校验规则：必须是合法 **https** 绝对地址（http 会拒绝，ticket 挂 URL 回跳会泄露）；配置了 `allowed_domains` 时域名必须命中，否则 `403`。

### 2. 微信回调（自动处理，业务方无需关心）

`GET /auth/wechat/callback`——微信带着 `code`/`state` 302 回来（协议固定）。解密 state 得到 target（失败/过期返回 400），校验通过后跳回 `target?login_ticket=<加密票据>`；用户拒绝授权则跳回 `target?auth_error=user_denied_or_no_code`。

## 接入指南（推荐路线：业务服务端本地解密 ticket）

> 端到端流程、失败表现与多域名说明见上文 **「使用流程（端到端）」**；本节给出每一步可直接落地的代码。

职责划分：前端只发起授权和**原样搬运 ticket**；openid 的产生在代理（callback 内 code 换 token），openid 的**解密与建立登录态在业务服务端**——前端转述的 openid 不可信（可直接 POST 伪造），必须由业务服务端用共享的 `secret_key` 解密票据产生。

### 第 1 步：前端发起授权（传 target）

```js
// 1. 发起授权：拿到跳转地址（微信内置浏览器中执行）
const res = await fetch('https://auth.example.com/auth/wechat/login', {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ target: 'https://app.example.com/auth/callback' })
});
const { authorize_url } = await res.json();

// 2. 跳转微信授权页（浏览器 GET 导航，微信协议要求）
location.href = authorize_url;
```

### 第 2 步：前端回调页只做搬运（不解析 ticket）

```js
// target 对应页面
const params = new URLSearchParams(location.search);
const ticket = params.get('login_ticket');
const err = params.get('auth_error');

if (ticket) {
  // 从地址栏抹掉 ticket，避免留在历史记录/分享链接里
  history.replaceState(null, '', location.pathname);

  // 原样转交业务后端，由后端本地解密（不要在前端解析或向任何接口提交 openid）
  await fetch('/api/wx-login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ ticket })
  });
  // 后端校验通过并换发自家 session/JWT 后，跳回来源页
  location.href = sessionStorage.getItem('login_from') || '/';
} else if (err) {
  // 用户拒绝授权 / 换票失败，展示提示或重试
}
```

**"回到用户来源页面"怎么做？** 在发起授权前把当前路由存进 `sessionStorage`，回调页处理完再跳回去：

```js
// 发起授权前
sessionStorage.setItem('login_from', location.pathname + location.search);
```

### 第 3 步：业务服务端本地解密 ticket 并建立登录态（Go 示例）

**票据格式**（与代理 `seal.go` 完全一致，仅用标准库即可解密）：

```
login_ticket = base64url无填充( nonce(12字节) || AES-256-GCM密文 )
密文明文      = JSON {"o":openid, "n":nickname, "h":headimg, "e":过期Unix秒}
密钥          = secret_key 为 64 位 hex 时直接 hex 解码为 32 字节，
                否则取 SHA-256(secret_key) 作为 32 字节 AES-256 密钥
```

```go
// POST /api/wx-login —— 你自己的业务后端接口
func handleWxLogin(w http.ResponseWriter, r *http.Request) {
        var req struct {
                Ticket string `json:"ticket"`
        }
        if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Ticket == "" {
                http.Error(w, "缺少 ticket", http.StatusBadRequest)
                return
        }

        // 本地解密票据：解不出 = 伪造/篡改/过期（无需调用代理）
        openid, nickname, headimg, err := decryptTicket(secretKey, req.Ticket)
        if err != nil {
                http.Error(w, "ticket 无效或已过期", http.StatusUnauthorized)
                return
        }

        // 用 openid 在自己库里查/建用户，换发自家 session/JWT
        sess := loginOrCreate(openid, nickname, headimg)
        writeSessionCookie(w, sess)
}

// decryptTicket 与代理 seal.go 的 openTicket 逻辑一致（本项目测试保证两者互通）。
func decryptTicket(secret, ticket string) (openid, nickname, headimg string, err error) {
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
        if time.Now().Unix() > td.E {
                return "", "", "", errors.New("ticket 已过期，请重新发起授权")
        }
        return td.O, td.N, td.H, nil
}
```

要点：

- ticket 有效期默认 **2 分钟**，后端解密要即时；解密失败就让前端重新发起授权
- `secret_key` 必须与代理配置**完全一致**，保密等级等同 `app_secret`（能解票 ≠ 能签票，但持有密钥者既可解也可签，不要下发给前端或第三方）
- `snsapi_base` 时票据里只有 `o`（openid）；需要昵称头像把代理配置改为 `snsapi_userinfo`
- 无状态票据不可吊销：同一 ticket 在 TTL 内可重复解密，业务后端可在解密后做幂等/去重（如按 openid 记录已消费的票据指纹）
- 业务端只在**自己服务端**解密；前端拿到的始终是密文，任何人 POST 给你后端的 openid 明文都不可信

**前端须知**：

- 公众号网页授权必须在**微信内置浏览器**打开；PC/外部浏览器会提示链接无效
- `target` 必须是 https；配置了 `allowed_domains` 时必须是白名单内域名，否则 403
- 加密后的 state/ticket 会随内容变长，微信对 state 有 128 字节限制——**target 请尽量短**（精简路径与查询参数）

## 打包与部署

### Windows 上交叉编译 Linux 包（PowerShell）

```powershell
.\build-linux.ps1                        # 使用 PATH 中的 go
.\build-linux.ps1 -GoExe "C:\go\bin\go.exe"   # 显式指定 go 可执行文件
```

产出（`dist/` 目录）：

- `wx-auth-proxy-linux-amd64` —— Linux x86_64 静态二进制（CGO_ENABLED=0，-trimpath，去符号）

部署（Linux 服务器）：

```bash
# 上传二进制后
chmod +x wx-auth-proxy
cp config.yaml.example config.yaml && vi config.yaml   # 填好后 chmod 600 config.yaml
./wx-auth-proxy      # 自动读取 ./config.yaml
```

### 本地直接构建

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o wx-auth-proxy-linux-amd64 .
```

## 上线注意

1. 微信后台「网页授权域名」需配置为代理服务的域名（区分公众号 vs 开放平台网站应用，扫码登录请改用 `open.weixin.qq.com/connect/qrconnect`，代码中 `BuildAuthorizeURL` 的 host 换一下即可）。
2. 代理服务必须 HTTPS 公网可达；建议前面挂 Nginx/Caddy 做 TLS 终止。
3. **生产务必配置 `allowed_domains`**：不配置时代理可为任意 https 域名签发授权会话，等于开放跳板（详见"加密能防什么、不能防什么"）。
4. `secret_key` 保密管理（等同 app_secret），代理与业务服务端**必须一致**；更换会使进行中的授权与票据失效。不要下发给前端或第三方。
5. 无状态票据不可吊销：泄露的 ticket 在 TTL（默认 2 分钟）内可被任何持密方解密，前端应立即转交并从地址栏抹除；业务后端可按 openid 做幂等/去重；需要"真一次性"语义时再引入存储（如 Redis GETDEL）。

## 文件说明

- `main.go` —— 入口、`-config` 参数与配置自动发现、路由、优雅退出
- `config.go` —— YAML/JSON 配置文件与环境变量两种加载方式 + 共享校验
- `seal.go` —— AES-256-GCM 加解密：state（target+过期）与 ticket（用户信息+过期），TicketData 定义，票据解密参考实现
- `wechat.go` —— 微信 OAuth2 接口客户端
- `handlers.go` —— login / callback 两个端点
- `sign_test.go` —— 加密 roundtrip/篡改/过期、票据按文档格式独立解密互通、login 校验、域名闸门、配置加载(YAML/JSON)的单元测试
- `config.yaml.example` / `config.json.example` —— 配置文件模板（二选一）
- `build-linux.ps1` —— Windows PowerShell 交叉编译 Linux amd64 裸二进制（不打压缩包）