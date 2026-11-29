# Thực hành dùng pandas để phân tích sự kiện đăng nhập Windows từ CSV.
import pandas as pd

CSV_PATH = r"D:\windows-auth-log-triage\samples\auth_events.csv"
df = pd.read_csv(CSV_PATH)
# Chuyển cột timestamp từ chuỗi sang kiểu datetime để sort và tính khoảng thời gian
df["timestamp"] = pd.to_datetime(df["timestamp"])

# Mốc 1: Thống kê đăng nhập thất bại theo nhóm
# Lọc ra các sự kiện đăng nhập thất bại (Event ID 4625)
df_login_fail = df[df["event_id"] == 4625]

number_login_fail = (
    df_login_fail
    # Gom nhóm các sự kiện có cùng tài khoản, IP nguồn và máy đích
    .groupby(["account", "source_ip", "host"])
    # Đếm tổng số dòng (số lần đăng nhập thất bại) trong mỗi nhóm
    .size()
    # Chuyển kết quả Series về DataFrame và đặt tên cột đếm là "failed_count"
    .reset_index(name="failed_count")
    # Sắp xếp giảm dần theo số lần thất bại để đưa nhóm bất thường lên đầu
    .sort_values("failed_count", ascending=False)
)

# In kết quả thống kê Mốc 1
#print(number_login_fail)

# Mốc 2: Phát hiện brute-force trong cửa sổ 60 giây & xác định thời điểm chạm ngưỡng
TIME_WINDOWS = 60
FAIL_THRESHOLD = 5
GROUP_COLS = ["account", "source_ip", "host"]

# Sắp xếp các sự kiện 4625 tăng dần theo nhóm và timestamp để đảm bảo đúng thứ tự thời gian
df_login_fail_sorted = df_login_fail.sort_values(
    GROUP_COLS + ["timestamp"]
).reset_index(drop=True)

# Với mỗi sự kiện thứ i trong cùng nhóm, tính khoảng thời gian tới sự kiện thứ (i - 4).
# Nếu 5 lần liên tiếp (từ i - 4 đến i) gói gọn trong <= 60 giây thì tại sự kiện i đã đạt ngưỡng >= 5 lần/60s.
window_span = (
    df_login_fail_sorted
    .groupby(GROUP_COLS)["timestamp"]
    .diff(FAIL_THRESHOLD - 1)
)

# Lọc ra tất cả các lần thất bại mà cửa sổ 60 giây kết thúc tại đó có >= 5 lần thất bại
df_threshold_hits = df_login_fail_sorted[
    window_span <= pd.Timedelta(seconds=TIME_WINDOWS)
]

# Với mỗi nhóm, lấy thời điểm chạm ngưỡng đầu tiên (timestamp nhỏ nhất)
threshold_groups = (
    df_threshold_hits
    .groupby(GROUP_COLS)["timestamp"]
    .min()
    .reset_index(name="threshold_time")
    .sort_values("threshold_time")
    .reset_index(drop=True)
)

# In kết quả Mốc 2
print(threshold_groups)

# Mốc 3: Phát hiện đăng nhập thành công sau khi chạm ngưỡng (nghi vấn bị chiếm tài khoản)
# Lọc các sự kiện đăng nhập thành công (Event ID 4624) và đổi tên timestamp thành success_time
df_login_success = (
    df[df["event_id"] == 4624][GROUP_COLS + ["timestamp"]]
    .rename(columns={"timestamp": "success_time"})
)

# Ghép (inner join) các sự kiện 4624 với danh sách nhóm chạm ngưỡng ở Mốc 2
# theo đúng cả 3 trường (account, source_ip, host)
merged_success = pd.merge(
    df_login_success,
    threshold_groups,
    on=GROUP_COLS,
    how="inner",
)

# Chỉ giữ lại các sự kiện 4624 xảy ra sau thời điểm chạm ngưỡng (success_time > threshold_time)
post_threshold_success = (
    merged_success[merged_success["success_time"] > merged_success["threshold_time"]]
    [GROUP_COLS + ["threshold_time", "success_time"]]
    .sort_values("success_time")
    .reset_index(drop=True)
)

# In kết quả Mốc 3
print("\n=== Mốc 3: Đăng nhập thành công (4624) sau khi chạm ngưỡng ===")
print(post_threshold_success.to_string(index=False))