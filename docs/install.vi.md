# Cài đặt Wardori

Bản tiếng Anh: [dòng lệnh](install.md), [tự host](self-hosting.md) (đầy đủ hơn về sao lưu, khôi phục, nâng cấp)

Mỗi khối lệnh copy và chạy nguyên khối. Hỗ trợ Linux, macOS và Windows.

| Bạn cần | Làm phần |
|---|---|
| Chỉ quét trên máy | 1, 2 |
| Dashboard cho cả nhóm | 1, 2, 3, 4 |
| SSO và phân quyền | 5, 6 |
| Quét tự động trong CI | 7 |

Ổ đĩa trống: khoảng 3 GB cho công cụ dòng lệnh, 10 GB nếu chạy cả dashboard bằng Docker.

## 1. Cài công cụ dòng lệnh

```bash
curl -fsSL https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.sh | sh
```

Trên Windows, trong PowerShell:

```powershell
irm https://raw.githubusercontent.com/Nguyenybin2015/wardori/main/install.ps1 | iex
```

Lệnh này cài `wardori` vào `~/.local/bin` (Windows: `%LOCALAPPDATA%\wardori\bin`) và tải các công cụ quét. Chạy lại để cập nhật.

Nếu muốn tự build, lấy mã nguồn và chuẩn bị Go 1.27, Node 22:

```bash
git clone https://github.com/Nguyenybin2015/wardori
cd wardori
```

Cài Go trên Linux x86-64 nếu chưa có:

```bash
curl -fsSLO https://go.dev/dl/go1.27.5.linux-amd64.tar.gz
mkdir -p ~/.local/opt/go1.27.5
tar -xzf go1.27.5.linux-amd64.tar.gz -C ~/.local/opt/go1.27.5 --strip-components=1
rm go1.27.5.linux-amd64.tar.gz
export PATH="$HOME/.local/opt/go1.27.5/bin:$PATH"
```

Build và cài:

```bash
make install
```

Nếu báo `command not found: wardori`:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.zshrc    # bash: ~/.bashrc
export PATH="$HOME/.local/bin:$PATH"
```

## 2. Quét thử

```bash
cd /duong/dan/du-an
wardori init
wardori scan .
```

Lần đầu chậm hơn vì phải tải dữ liệu lỗ hổng (khoảng 2 GB sau khi giải nén).

```bash
wardori scan . -o html=bao-cao.html     # báo cáo mở bằng trình duyệt
wardori scan . --only secret            # chỉ tìm mật khẩu, khóa bị lộ
wardori container nginx:latest          # quét image
wardori sbom . -o sbom.json             # danh sách thành phần
wardori fix .                           # xem kế hoạch nâng cấp
wardori fix . --apply                   # sửa file; nhớ chạy test sau đó
```

Mã thoát: 0 sạch, 1 có lỗi vượt ngưỡng, 2 quét không trọn vẹn.

Dòng `WARNING` cho biết phần nào chưa kiểm tra được, ví dụ `package.json` không có lockfile. Thêm `--strict`
để những trường hợp đó cũng trả về mã 2.

Quét khi không có mạng: quét một lần khi có mạng, chạy `wardori tools update-db .`, rồi dùng
`wardori scan . --offline`.

## 3. Chạy dashboard

Chạy phần này và các bước về server bên dưới trong thư mục mã nguồn Wardori:

```bash
git clone https://github.com/Nguyenybin2015/wardori
cd wardori
```

```bash
cp .env.example .env
chmod 600 .env
sed -i.bak "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=$(openssl rand -hex 24)|; s|^WARDORI_SECRET_KEY=.*|WARDORI_SECRET_KEY=$(openssl rand -base64 32)|" .env && rm .env.bak
docker compose up -d
docker compose ps
```

Chỉ chạy khối này **một lần**: chạy lại sẽ đổi mật khẩu trong `.env` và server không vào được
database cũ. Cất một bản sao của `.env` ở nơi an toàn.

Tạo quản trị viên (mật khẩu từ 12 ký tự, sẽ hiện trên màn hình khi gõ):

```bash
docker compose exec wardori wardori user create ban@example.com --org default
```

Mở <http://localhost:8686> và đăng nhập.

## 4. Đẩy kết quả lên dashboard

Tạo key trong **Settings > API tokens**, rồi:

```bash
export WARDORI_URL=http://localhost:8686
export WARDORI_TOKEN=wdr_dan_key_vao_day
wardori scan . --push
```

Dashboard cũng tự clone và quét repo: **Projects > Add a project**, dán địa chỉ `https://...`.
Repo riêng tư cần vai trò member trở lên cho cả tổ chức và `WARDORI_GIT_TOKEN` (chỉ quyền đọc) trong `.env`, rồi `docker compose up -d`.

### Key riêng cho từng project

Trong trang project, bấm **Create scan key**. Key chỉ đẩy được kết quả vào đúng project và môi
trường đó; đẩy chỗ khác sẽ bị từ chối (403). Lưu key ngay vì chỉ hiện một lần.

```bash
export WARDORI_URL=http://localhost:8686
export WARDORI_TOKEN=wdr_dan_key_vao_day
wardori scan . --project "acme/shop" --env production --push
```

## 5. Đăng nhập một lần (SSO)

Cần `WARDORI_SECRET_KEY` trong `.env` (khối lệnh ở phần 3 đã tạo sẵn) và
`WARDORI_PUBLIC_URL` đúng địa chỉ người dùng mở.

1. Mở **Settings > Single sign-on**, copy **Redirect URL**. Đăng ký chính xác địa chỉ này, không
   dùng ký tự đại diện `*`.
2. Tạo ứng dụng web OIDC (confidential) ở hệ thống đăng nhập, lấy Client ID và Client secret.
3. Điền issuer:

   | Hệ thống | Issuer | Nhóm |
   |---|---|---|
   | Google Workspace | `https://accounts.google.com` | Google không gửi nhóm; gán người dùng trong Wardori. Bắt buộc điền **Allowed email domains**. |
   | Microsoft Entra ID | `https://login.microsoftonline.com/TENANT_ID/v2.0` | Thêm groups claim, chọn "Groups assigned to the application". Claim chứa ID của nhóm. |
   | Okta | `https://YOUR-ORG.okta.com` | Thêm groups claim cho ứng dụng |
   | Keycloak | `https://keycloak.example.com/realms/TEN_REALM` | Thêm mapper "Group Membership", tắt "Full group path" |

4. Để **Role of new users** là `none`, lưu, rồi đăng nhập thử bằng cửa sổ ẩn danh.
5. Chỉ bật **Require single sign-on** sau khi thử thành công. Tài khoản admin có mật khẩu vẫn vào được, để
   phòng khi SSO hỏng; hãy giữ ít nhất một tài khoản như vậy.

Keycloak trong mạng nội bộ: đặt `WARDORI_ALLOW_PRIVATE_SSO=1` trong `.env` rồi `docker compose up -d`.

## 6. Phân quyền theo project và môi trường

1. **Settings > Environments**: có sẵn development, staging, production.
2. **Settings > Groups**: tạo nhóm. Muốn khớp với SSO, điền tên (hoặc ID với Entra) của nhóm bên đó.
3. **Settings > Access > Add a grant**: chọn nhóm, vai trò, project, môi trường.

| Ai | Vai trò | Project | Môi trường |
|---|---|---|---|
| Backend | member | `acme/shop*` | development |
| Backend | viewer | `acme/shop*` | production |
| Security | member | tất cả | tất cả |

Người dùng cần có vai trò tổ chức là `none`; nếu không, vai trò đó áp dụng cho mọi project. Xem
quyền thực tế của một người ở **Settings > Users > View access**. Chi tiết: [access.md](access.md).

## 7. CI

Thay `COMMIT_SHA` bên dưới bằng mã commit đầy đủ của một [bản phát hành](https://github.com/Nguyenybin2015/wardori/releases),
không dùng `main`, vì action này nhận được token của bạn. Trong repo cần quét, tạo
`.github/workflows/wardori.yml`:

```yaml
name: wardori
on: [push, pull_request]
permissions:
  contents: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Nguyenybin2015/wardori@COMMIT_SHA
        with:
          comment: "true"
          url: ${{ vars.WARDORI_URL }}
          token: ${{ secrets.WARDORI_TOKEN }}
```

Với pull request, `.wardori.yml` được đọc từ nhánh gốc, nên một PR không thể tự nới lỏng phần kiểm tra của
chính nó. Bỏ `url` và `token` nếu không dùng dashboard. Với PR từ fork hoặc Dependabot không có `secrets.WARDORI_TOKEN`,
action vẫn quét bình thường và tự bỏ qua `--push`. Dashboard phải truy cập được từ máy chạy CI qua https.
GitLab: xem `deploy/gitlab-ci.yml`.

## 8. Đưa lên máy chủ

Cổng 8686 chỉ mở cho chính máy đó. Đặt reverse proxy có TLS phía trước, ví dụ Caddy
(`/etc/caddy/Caddyfile`):

```
wardori.example.com {
    reverse_proxy 127.0.0.1:8686
}
```

Đặt `WARDORI_PUBLIC_URL=https://wardori.example.com` trong `.env`. Khai báo thêm proxy để giới
hạn đăng nhập nhận đúng địa chỉ người dùng; lệnh này in ra giá trị cho `WARDORI_TRUSTED_PROXIES`:

```bash
docker network inspect wardori_default -f '{{(index .IPAM.Config 0).Gateway}}/32'
```

Điền giá trị vào `.env` rồi chạy `docker compose up -d`.

Danh sách đầy đủ các biến cấu hình: [configuration.md](configuration.md).

## 9. Vận hành

```bash
docker compose logs -f wardori                                                                                                             # xem log
bash -euo pipefail -c 'umask 077; docker compose exec -T db pg_dump -U wardori --clean --if-exists wardori | gzip > backup.sql.gz.tmp && gzip -t backup.sql.gz.tmp && mv -f backup.sql.gz.tmp backup.sql.gz && install -m 600 .env backup.env'  # sao lưu
docker compose pull wardori && docker compose up -d --wait                                                                                 # cập nhật
docker compose down                                                                                                                        # dừng, giữ dữ liệu
```

`docker compose down -v` **xóa toàn bộ dữ liệu**.

## Lỗi thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| `versions are not pinned by a lockfile` | Tạo lockfile (ví dụ `npm install --package-lock-only`) rồi quét lại. |
| `scan incomplete` | Một máy quét lỗi, tên của nó nằm trong thông báo. Thử `wardori tools install`. |
| `no space left on device` | Dọn ổ đĩa. Dữ liệu của Trivy nằm ở `~/.cache/trivy`. |
| Cổng 8686 đã bị dùng | Đổi `127.0.0.1:8686:8686` trong `docker-compose.yml`, ví dụ `127.0.0.1:8690:8686`, và sửa `WARDORI_PUBLIC_URL`. |
| `password authentication failed` | `.env` bị đổi sau lần chạy đầu. Khôi phục `POSTGRES_PASSWORD` cũ. |
