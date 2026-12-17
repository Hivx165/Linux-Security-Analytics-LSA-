# Linux Security Analytics (LSA)

Hệ thống phát hiện và tương quan sự kiện bảo mật trên Ubuntu Linux (Rule-based mini-SIEM bằng Python + SQLite + CLI).

## Kiến trúc tổng quan

```text
Log Collection (SSH, Journald, Auditd)
  → Parsing & Normalization (Unified Event Schema, UTC)
  → Event Storage (SQLite WAL)
  → Detection Engine (YAML Single-Event & Threshold Rules)
  → Correlation Engine (Multi-Event / Cross-Source Sequences)
  → Alert Management & CLI
```

## Thiết lập môi trường (Phase 0)

### 1. Tạo môi trường ảo Python và cài đặt ở chế độ phát triển

```bash
python3 -m venv --system-site-packages .venv
source .venv/bin/activate
pip install --no-build-isolation --no-deps -e .
```

### 2. Cài đặt và cấu hình `auditd` theo nguyên tắc Least Privilege (chỉ dùng `sudo` 1 lần)

LSA **không chạy bằng `root`**. Để user thường trong nhóm `adm` đọc được `/var/log/audit/audit.log`:

```bash
# 1) Cài đặt auditd
sudo apt update && sudo apt install -y auditd

# 2) Cấu hình cho nhóm adm đọc audit.log (thay vì chỉ root)
sudo sed -i 's/^log_group = .*/log_group = adm/' /etc/audit/auditd.conf

# 3) Triển khai bộ rules giám sát của LSA
sudo cp config/auditd/99-lsa.rules /etc/audit/rules.d/99-lsa.rules
sudo augenrules --load

# 4) Khởi động lại dịch vụ auditd để áp dụng log_group
sudo systemctl enable --now auditd
sudo service auditd restart
```

### 3. Kiểm tra sẵn sàng môi trường (chạy bằng user thường)

```bash
lsa check-env
```

## Kiểm thử

```bash
python -m pytest
```
