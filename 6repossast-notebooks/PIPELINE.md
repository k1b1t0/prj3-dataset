# `6repossast-notebooks` — Pipeline & Threats to Validity

## Các bước xử lý (`01_build_sast_6repos.ipynb`)
- Nạp `1002_vulnerabilities_backlog.jsonl` + `6` file checkpoint `outputs/sast_checkpoints/sast_*.jsonl`.
- Lọc đường dẫn test (`/test/`, `/tests/`).
- Chỉ giữ bản ghi có `fix_verification_tier` thuộc `{sast_full_verified, sast_mixed_verified, sast_source_verified}` và `edit_type` thuộc `{M, R_edit}`.
- Ánh xạ `cwe → PILLAR_01..10`, chuẩn hóa `r_i`, `c_i` từ `consensus_audit`, `e_i` sang `{1,2,3,5,8}`.
- Dựng `4` đội semi-synthetic (`seed=42`, round-robin + weighted overlap) và hiệu chuẩn `caps = 8.0/10.0/14.5`.

## Bảng lọc (`drop_counts` từ `2,103` bản ghi thô → `99` mẫu sạch)
- `edit_D`: **`956`** (xóa file / xóa cảnh báo, không phải bản vá sửa mã).
- `unfixed_at_head`: **`711`** (chưa được vá ở `HEAD`; giữ lại ở gói `sast_6repos_with_unfixed`).
- `build/sonar`: **`307`** = `sonar_unavailable` (`188`) + `build_failed_skip` (`119`).
- `excluded_test`: **`19`**; `timeout_skip`: **`6`**; `sast_full_verified` (`edit_type=untouched`): **`5`**.
- Còn lại: **`99`** mẫu sạch (`25` commit sửa lỗi, `4` repo). *(Lưu ý: trên gói `with_unfixed`, `711` dòng `unfixed_at_head` được giữ lại → `n=810`.)*

## Giới hạn (Threats to Validity)
- Quy mô rất nhỏ và thưa (`99` mẫu trải dài `201` sprint, `42` active; `rho_act = 0.24/0.19/0.13`), không tạo đủ cạnh tranh năng lực đội để phân biệt thuật toán lập lịch.
- Đội nhóm là semi-synthetic (`seed=42`), không suy từ lịch sử `< T0` theo repo.
- Dùng làm **đối chứng lịch sử / quy mô nhỏ**, không dùng làm benchmark chính.
