# Fullstack RBAC — IT4409 (bộ mã tham khảo)

Ứng dụng Quản lý Người dùng & Phân quyền RBAC theo **Ex3. Fullstack RBAC - 20261.pdf**, sử dụng Node.js, Express 5, MongoDB/Mongoose, JWT, React 18 CDN, Axios.

> **Lưu ý học thuật:** Đề bài quy định không dùng AI sinh toàn bộ code để nộp. Bộ mã này là bản tham khảo để đọc, kiểm thử, tự chỉnh sửa và luyện vấn đáp. Chỉ nộp phần bạn thực sự tự làm, kiểm chứng và khai báo AI đúng thực tế. Không được khai báo đã triển khai online hoặc đã chạy Postman nếu chưa thực hiện.

## Khởi động nhanh

Cần **Node.js >=20**, một MongoDB đang chạy (hoặc MongoDB Atlas), và trình duyệt có Internet để tải React/Babel/Axios CDN.

Trong PowerShell, chạy `Copy-Item .env.example .env` sau khi chuyển vào thư mục `backend`. Trong Bash, dùng lệnh `cp` ở dưới.

```bash
cd backend
cp .env.example .env
npm ci
# sửa MONGODB_URI và JWT_SECRET trong .env
npm run seed
npm start
```

Mở `http://localhost:3001/` — server có thể phục vụ sẵn Frontend cùng origin. Hoặc mở `frontend/index.html` bằng VS Code Live Server tại `http://127.0.0.1:5500`.

**Lưu ý:** Tài khoản admin được tạo khi seed với `SEED_ADMIN_EMAIL/PASSWORD` trong `.env`. Muốn thử cả 4 vai trò hoặc chạy Postman, điền thêm `SEED_MANAGER_*`, `SEED_AUDITOR_*`, `SEED_MEMBER_*`, rồi chạy lại seed. Seed không ghi đè tài khoản đã tồn tại.

## Biến môi trường

| Biến | Mục đích |
| --- | --- |
| `MONGODB_URI` | Kết nối tới cơ sở dữ liệu dùng cho backend và seed. |
| `JWT_SECRET` | Khóa ký JWT, tối thiểu 32 ký tự. |
| `ACCESS_TOKEN_TTL` | Thời hạn token tính bằng giây, mặc định 3600. |
| `PORT` | Cổng HTTP, mặc định 3001. |

## Cấu trúc

- `backend/models/`: User, Role, Permission.
- `backend/middleware/auth.js`: JWT + kiểm tra permission từ DB mỗi request.
- `backend/routes/`: Auth, Users, Roles, Permissions theo URI đề bài.
- `backend/utils/http.js`: DTO, chuẩn hóa lỗi, validation, query.
- `backend/utils/rbac.js`: chống leo thang đặc quyền, bảo vệ super-admin.
- `backend/seed.js`: 10 permissions, 4 system roles, tài khoản mẫu khi được cấu hình.
- `frontend/index.html`: React + Axios + CSS trong một file.
- `postman/IT4409_RBAC_T01-T24.postman_collection.json`: bộ request & assertions chưa thực thi.
- `backend/tests/`: kiểm tra logic thuần (không cần MongoDB).

## Xác thực API

Gửi `POST /api/v1/auth/tokens` với JSON gồm `grantType` đặt thành `password`, `email` và `password`. Dùng `accessToken` trong phản hồi để gửi header `Authorization: Bearer <accessToken>` khi gọi `GET /api/v1/me`. Endpoint này trả hồ sơ và danh sách quyền hiệu lực của tài khoản.

## Cấu hình triển khai

- Bản frontend trong repo đặt sẵn `window.RBAC_API_BASE` trỏ tới API trên Render. Khi triển khai frontend riêng, chỉnh giá trị này thành URL API của backend đang dùng, bao gồm `/api/v1`.
- Để dùng backend cục bộ, bỏ đoạn gán `window.RBAC_API_BASE` trong `frontend/index.html`. Khi được phục vụ qua Express, frontend gọi `/api/v1` trên cùng origin. Với Live Server ở cổng 5500 hoặc 5501, frontend gọi `http://localhost:3001/api/v1`.
- Đặt `CORS_ORIGINS` thành danh sách origin phân cách bằng dấu phẩy, ví dụ `https://frontend.example.com,http://127.0.0.1:5500`. Nếu trình duyệt báo lỗi CORS, đối chiếu giao thức, host và cổng của frontend với danh sách này.
- Thiết lập `MONGODB_URI`, `JWT_SECRET` trên host bằng biến môi trường, không commit `.env`.
- File React CDN cần mạng Internet. Đây là phương án theo đề, không phải frontend production tối ưu.

## Kiểm thử

```bash
cd backend
npm test
```

`npm test` chạy các bài kiểm tra logic của backend mà không cần MongoDB. Các bài kiểm tra bao gồm validation, dữ liệu trả về của user và các quy tắc gán quyền.

Import `postman/IT4409_RBAC_T01-T24.postman_collection.json` và đặt biến collection `base_url` thành URL đầy đủ tới API, ví dụ `http://localhost:3001/api/v1`. Sau đó chạy thư mục `00 - Chuẩn bị` trước rồi `01 - Test cases T01–T24` theo thứ tự. Thay email/password nếu thay các giá trị seed. Bản collection làm rõ các test độc lập và có những test phụ T13a/b, T15a/b, T17a/b. Một số bài kiểm thử thay đổi dữ liệu (xóa/gỡ role), nên nên chạy trên DB thử nghiệm hoặc seed lại.

## Cảnh báo/giới hạn

- **Chưa có xác nhận chạy trên MongoDB thật/triển khai online** trong môi trường tạo mã này; kết quả Postman chỉ là kỳ vọng, không phải kết quả đã đo.
- Ràng buộc `LAST_SUPER_ADMIN` được kiểm tra trước thao tác; với tải đồng thời cao cần thêm transaction/locking để loại bỏ race condition.
- Bộ mã đang tập trung phần bắt buộc; refresh token, lịch sử audit, ETag và đổi mật khẩu thuộc phần cộng điểm chưa triển khai.
- Xử lý quyền ở Backend, không phụ thuộc vào nút ẩn ở giao diện.
