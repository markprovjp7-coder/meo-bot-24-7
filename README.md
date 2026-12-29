# MEO V8.5 — BOT EDITION server

Server licensing + Telegram admin bot cho bản **MEO V8.5 BOT EDITION**.

## Thành phần

- Python 3.11+ · chỉ dùng thư viện chuẩn, không cần cài pip package.
- `server.py`: REST API cho IPA (`/api/register`, `/api/status`, `/api/report`)
  và long-poll Telegram Bot API.
- Nút Telegram **🔓 Unlock / ⛔ Block** dưới thông báo thiết bị.
- Dữ liệu thiết bị: `data/state.json`.

## Biến môi trường / GitHub Secrets

| Biến | Ý nghĩa |
|---|---|
| `BOT_TOKEN` | Token BotFather — **chỉ để trên server, không nhúng IPA** |
| `ADMIN_USERNAME` | `tony2027usa` |
| `ADMIN_CHAT_ID` | chat_id Telegram của admin (để gửi thông báo) |
| `ADMIN_USER_ID` | user_id Telegram của admin |
| `AUTO_BAN_TAMPER` | `0` (admin tự bấm Block) hoặc `1` (tự ban khi báo tamper) |
| `PORT` | Render tự cấp; mặc định local `8787` |

Không bao giờ commit file `.env` hay `data/state.json` lên repo public.

## Chạy local

```powershell
Copy-Item .env.example .env
# sửa .env: BOT_TOKEN=..., ADMIN_CHAT_ID=..., ADMIN_USER_ID=...
python server.py
```

Mở Telegram từ tài khoản **@tony2027usa**, nhắn `/start` cho bot một lần.
Thử `http://127.0.0.1:8787/api/health`.

## Deploy 24/7

### Cách 1 — Render Blueprint (khuyến nghị, có HTTPS + cổng vào)

1. Trên Render: **New → Blueprint → chọn repo này** (`render.yaml` đã có sẵn).
2. Điền secret `BOT_TOKEN` khi Render hỏi.
3. Sau khi deploy, copy URL dạng `https://meo-bot-api.onrender.com`.
4. Trong GitHub repo: **Settings → Secrets and variables → Actions → Variables →
   New repository variable**: `MEO_API_URL = https://meo-bot-api.onrender.com`.
   Workflow `keepalive.yml` sẽ ping `/api/health` mỗi 10 phút để giữ Render free
   không ngủ.
5. Build lại IPA BOT EDITION với `MEO_BOT_API_BASE` = URL Render rồi cài lại.

### Cách 2 — VPS / Docker (ổn định nhất)

```bash
sudo cp -r . /opt/meo-bot-server
cd /opt/meo-bot-server
cp .env.example .env && nano .env
docker build -t meo-bot .
docker run -d --restart=always --env-file .env -p 8787:8787 meo-bot
```

Đặt Caddy/Nginx HTTPS phía trước (bắt buộc cho iOS/ATS) rồi trỏ IPA vào domain.

### Cách 3 — GitHub Actions + Cloudflare quick tunnel (đã cấu hình sẵn)

Workflow `.github/workflows/meo-bot-24-7.yml` chạy server trên runner GitHub,
mở một Cloudflare quick tunnel HTTPS tạm, ghi URL vào `api-url.txt` và định kỳ
commit state đã mã hóa vào `data/state.enc`. IPA BOT EDITION đọc URL mới nhất
từ `api-url.txt` mỗi lần mở cổng.

Repo cần 2 **Actions Secrets**: `BOT_TOKEN`, `STATE_KEY`.
Lịch chạy 30 phút/lần, mỗi lượt tối đa 5 giờ 30 phút và có một lượt chờ kế tiếp
(`concurrency` không hủy lượt đang chạy). Tunnel là loại tạm, có thể đổi URL
giữa các lượt; IPA tự tìm URL mới nên không cần build lại. Đây là phương án
tiết kiệm, không cam kết SLA như VPS/Render.

## API

`POST` dạng `application/x-www-form-urlencoded` (Unity `WWWForm`) hoặc JSON:

- `/api/register`: `device_id, device_name, ios, model, build`
  → `{"ok":true,"status":"pending|approved|banned","token":"..."}`
- `/api/status`: `device_id, token` → `{"ok":true,"status":"..."}`
- `/api/report`: `device_id, token, reason, detail` → cảnh báo tamper tới admin

## Lệnh admin

`/start` `/pending` `/devices` `/status` `/unlock` `/delete` `/restore`
`/auto on` `/auto off` `/approveall`

Hoặc bấm trực tiếp hai nút dưới thông báo thiết bị. Trạng thái được lưu theo mã
máy cố định `MEO-...`, nên mỗi máy chỉ cần duyệt một lần.

### Tự động duyệt

- Mặc định `AUTO_APPROVE=1`: thiết bị mới được server duyệt `approved` ngay,
  bot vẫn gửi thông báo (kèm nút ⛔ Block và nút ⚡ bật/tắt tự động duyệt).
- Admin có thể tắt bằng `/auto off` hoặc bấm nút **⚡ Tự động duyệt** dưới tin
  nhắn; bật lại bằng `/auto on`. Khi bật lại, toàn bộ máy `pending` được duyệt.
- `/approveall` duyệt ngay tất cả máy đang chờ.

### Danh sách thiết bị

`/devices` hoặc `/pending` gửi danh sách **có số thứ tự**, trạng thái, tên máy,
mã máy, model, iOS và thời gian đăng ký. Mỗi máy có nút **📋 Copy ID #n** để
copy nhanh mã máy. Danh sách chia trang 8 máy, có nút Trang trước / Trang sau.
Có thể lọc: `/devices approved`, `/devices pending`, `/devices banned`.

## Lưu ý bảo mật

Không có hệ thống “không thể crack” tuyệt đối. Lớp này gồm phê duyệt server,
token theo máy, kiểm tra checksum payload/bundle id/global hook và cảnh báo qua
bot. `/delete` khóa quyền vào menu và đóng game; không xóa dữ liệu người dùng
và không khôi phục file game gốc. Không đưa token bot hay `.env` vào IPA.
