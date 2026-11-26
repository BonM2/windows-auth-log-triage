# Windows Auth Log Triage

Bài thực hành SOC dùng pandas để phân tích sự kiện đăng nhập từ Windows Security Log đã xuất sang CSV.

## Các cột trong CSV

| Cột | Ý nghĩa |
| --- | --- |
| `timestamp` | Thời điểm ghi nhận sự kiện. |
| `event_id` | Mã sự kiện Windows. `4625` là đăng nhập thất bại và `4624` là đăng nhập thành công. |
| `account` | Tài khoản được dùng trong lần đăng nhập. |
| `source_ip` | Địa chỉ IP nguồn của lần đăng nhập. |
| `host` | Tên máy đích tiếp nhận lần đăng nhập. |

## Ba mốc thực hành

1. Đếm sự kiện đăng nhập thất bại `4625` theo từng nhóm có cùng `account`, `source_ip` và `host`.
2. Tìm các nhóm có ít nhất 5 lần đăng nhập thất bại trong cửa sổ 60 giây và xác định thời điểm mỗi nhóm chạm ngưỡng.
3. Tìm sự kiện đăng nhập thành công `4624` sau thời điểm chạm ngưỡng, khớp cả `account`, `source_ip` và `host`.
