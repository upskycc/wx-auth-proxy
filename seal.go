// 加密 state（无状态授权会话）：target + 过期时间用 AES-256-GCM 加密后直接作为微信 state 参数。
// 服务端唯一密钥保证密文不可伪造、不可篡改、不可读取；不落 Redis，重启/多实例天然共享。
// 注意：加密保证的是"该 state 由本服务签发且未被修改"，签发入口（login 的 target 校验）
// 才决定是否限制可回跳的域名——两者配合使用。
package main

import (
        "crypto/aes"
        "crypto/cipher"
        "crypto/rand"
        "crypto/sha256"
        "encoding/base64"
        "encoding/hex"
        "encoding/json"
        "errors"
        "fmt"
        "strconv"
        "strings"
        "time"
)

var b64 = base64.RawURLEncoding

// sealTarget 明文格式：target \x1f 过期Unix秒。用 \x1f 分隔避免对 target 做转义。
const sealSep = "\x1f"

// TicketData 票据对应的用户信息，AES-256-GCM 加密后整体作为 login_ticket（无状态，Exp 为过期 Unix 秒）。
type TicketData struct {
        OpenID   string `json:"o"`
        Nickname string `json:"n,omitempty"`
        HeadImg  string `json:"h,omitempty"`
        Exp      int64  `json:"e"`
}

type sealer struct {
        aead cipher.AEAD
}

// newSealer 由密钥短语派生 256 位密钥：输入为 64 位 hex（openssl rand -hex 32）时直接解码，
// 否则取 SHA-256(短语)。派生方式确定，任意非空短语都可用。
func newSealer(secret string) *sealer {
        var key [32]byte
        if decoded, err := hex.DecodeString(secret); err == nil && len(decoded) == 32 {
                copy(key[:], decoded)
        } else {
                key = sha256.Sum256([]byte(secret))
        }
        block, err := aes.NewCipher(key[:])
        if err != nil {
                panic(fmt.Sprintf("初始化加密器失败: %v", err)) // 32 字节密钥不会触发
        }
        gcm, err := cipher.NewGCM(block)
        if err != nil {
                panic(fmt.Sprintf("初始化 GCM 失败: %v", err)) // AES 块长下不会触发
        }
        return &sealer{aead: gcm}
}

// seal 生成 state：nonce || ciphertext 的 base64url（无填充，URL 安全）。
func (s *sealer) seal(target string, ttl time.Duration) (string, error) {
        plain := target + sealSep + strconv.FormatInt(time.Now().Add(ttl).Unix(), 10)
        nonce := make([]byte, s.aead.NonceSize()) // 每次随机 nonce，GCM 禁止复用
        if _, err := rand.Read(nonce); err != nil {
                return "", fmt.Errorf("生成随机数失败: %w", err)
        }
        return b64.EncodeToString(s.aead.Seal(nonce, nonce, []byte(plain), nil)), nil
}

// open 解开并校验 state：解密失败=被篡改/非本服务签发；过期=会话超时。
func (s *sealer) open(state string, now time.Time) (string, error) {
        raw, err := b64.DecodeString(state)
        if err != nil {
                return "", errors.New("state 格式非法，请重新发起授权")
        }
        ns := s.aead.NonceSize()
        if len(raw) < ns+len(sealSep) {
                return "", errors.New("state 内容不完整，请重新发起授权")
        }
        plain, err := s.aead.Open(nil, raw[:ns], raw[ns:], nil)
        if err != nil {
                return "", errors.New("state 无效或已被篡改，请重新发起授权")
        }
        parts := strings.SplitN(string(plain), sealSep, 2)
        if len(parts) != 2 {
                return "", errors.New("state 内容非法，请重新发起授权")
        }
        exp, err := strconv.ParseInt(parts[1], 10, 64)
        if err != nil || now.Unix() > exp {
                return "", errors.New("授权会话已过期，请重新发起授权")
        }
        return parts[0], nil
}

// sealTicket 将用户信息加密为无状态票据：不落任何存储，服务端零依赖。
// 代价是失去"一次性消费"——TTL 内重复提交同一 ticket 都能解出（信息不敏感 + 短 TTL 控制重放窗口）。
func (s *sealer) sealTicket(td TicketData, ttl time.Duration) (string, error) {
        td.Exp = time.Now().Add(ttl).Unix()
        plain, err := json.Marshal(td)
        if err != nil {
                return "", fmt.Errorf("序列化票据失败: %w", err)
        }
        nonce := make([]byte, s.aead.NonceSize())
        if _, err := rand.Read(nonce); err != nil {
                return "", fmt.Errorf("生成随机数失败: %w", err)
        }
        return b64.EncodeToString(s.aead.Seal(nonce, nonce, plain, nil)), nil
}

// openTicket 解密票据（本仓库内的参考实现，代理自身不再提供 HTTP 兑换端点）。
// 业务服务端按 README"票据格式与解密"章节用共享 secret_key 自行解密 login_ticket，
// 逻辑与此函数完全一致：base64url(RawURL 无填充) → nonce(12B) || AES-256-GCM 密文 → JSON。
func (s *sealer) openTicket(ticket string, now time.Time) (TicketData, error) {
        var td TicketData
        raw, err := b64.DecodeString(ticket)
        if err != nil {
                return td, errors.New("ticket 格式非法")
        }
        ns := s.aead.NonceSize()
        if len(raw) < ns+1 {
                return td, errors.New("ticket 内容不完整")
        }
        plain, err := s.aead.Open(nil, raw[:ns], raw[ns:], nil)
        if err != nil {
                return td, errors.New("ticket 无效或已被篡改")
        }
        if err := json.Unmarshal(plain, &td); err != nil || td.OpenID == "" {
                return td, errors.New("ticket 内容非法")
        }
        if now.Unix() > td.Exp {
                return td, errors.New("ticket 已过期，请重新发起授权")
        }
        return td, nil
}