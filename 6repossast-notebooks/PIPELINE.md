# `6repossast-notebooks` — Pipeline & Threats to Validity

## Các bước xử lý chi tiết (`01_build_sast_6repos.ipynb` — 7 bước)
1. **Bước 1–2 (Cấu hình & CWE-1000):** Thiết lập đường dẫn tương đối (`SAST_RAW_JSONL`, `CWE_XML_PATH`), nạp cây CWE-1000 (`929` parent nodes) để ánh xạ `CWE -> PILLAR_01..10`, và hàm `is_test()` loại đường dẫn `/test/`, `/tests/`.
2. **Bước 3 (Nạp dữ liệu thô & 6 checkpoint):** Đọc `1002_vulnerabilities_backlog.jsonl` (`2,103` commit-level SAST findings, `max_r = 9.5`) và ghép cặp theo `(repo, id)` với `6` file `outputs/sast_checkpoints/sast_*.jsonl`.
3. **Bước 4 (Lọc đa tầng & đếm `drop_counts`):**
   - Loại đường dẫn test (`is_test`).
   - Giữ bản ghi có `fix_verification_tier` thuộc `{sast_full_verified, sast_mixed_verified, sast_source_verified}` và `edit_type` thuộc `{M, R_edit}` có `fix_commit` hợp lệ (`99` mẫu sạch).
   - Các mẫu `unfixed_at_head` (`711`) được tách riêng để giữ lại ở gói `sast_6repos_with_unfixed` (và **không** ghi vào `drop_counts` của `sast_6repos_with_unfixed/meta.json`).
4. **Bước 5–6 (Chuẩn hóa, `teams.json` & hiệu chuẩn `caps`):**
   - Tính trục thời gian tương đối `14` ngày/sprint theo từng repo (`sprint_discovered >= 1`), chuẩn hóa `r_i = r_i / max_r`, `c_i` từ `consensus_audit.confidence`, `e_i` quy về `{1, 2, 3, 5, 8}`.
   - Dựng `4` đội semi-synthetic (`seed = 42`, round-robin + weighted overlap theo tổng `e_i` của từng `PILLAR`).
   - Hiệu chuẩn `capacities` (`tight = 8.0`, `nominal = 10.0`, `relaxed = 14.5`) và xuất `outputs/sast_6repos/` + `outputs/sast_6repos_with_unfixed/`.
5. **Bước 7 (Kiểm tra độ nhạy `edit_D`):** Thử nới `VALID_EDITS` sang `{'M', 'R_edit', 'D'}` vẫn giữ nguyên `n = 99` vì toàn bộ `956` dòng `edit_D` đều thuộc tier `deleted_at_head` (`608`) hoặc `file_deleted` (`348`), chưa được xác minh vá bằng SAST (`VALID_TIERS`). Kiểm tra sâu hơn cho thấy `956/956` dòng `edit_D` đều là `sonar_only` (`942` dòng có `delete_commit`, trong đó `690` file từng có chỉnh sửa trước khi bị xóa), nhưng không thể quét lại đoạn `[intro_commit, delete_commit^1]` do thiếu SonarQube server trong pipeline xác minh (`sonar_unavailable`).

## Bảng phân rã lọc theo từng repo (`2,103` → `99` mẫu sạch)
| Repo | Raw | `kept_clean` | `edit_D` | `unfixed_at_head` | `sonar_unavailable` | `build_failed_skip` | `excluded_test` | `sast_full_verified` (`untouched`) | `timeout_skip` |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `giraph` | 40 | **1** | 3 | 6 | 19 | 11 | 0 | 0 | 0 |
| `mall-swarm` | 86 | **7** | 39 | 30 | 10 | 0 | 0 | 0 | 0 |
| `skywalking` | 1,368 | **50** | 874 | 264 | 64 | 96 | 10 | 4 | 6 |
| `spring-cloud-kubernetes` | 2 | **0** | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| `spring-cloud-stream` | 117 | **0** | 14 | 80 | 1 | 12 | 9 | 1 | 0 |
| `train-ticket` | 490 | **41** | 24 | 331 | 94 | 0 | 0 | 0 | 0 |
| **Tổng** | **2,103** | **99** | **956** | **711** | **188** | **119** | **19** | **5** | **6** |

- **Lý do chỉ còn 4/6 repo có mẫu sạch:** `spring-cloud-kubernetes` (`n = 2`) toàn bộ bị `deleted_at_head` (`edit_D = 2`); `spring-cloud-stream` (`n = 117`) có `80` chưa vá, `14` bị xóa file, `22` lỗi build/sonar/test và `1` `sast_full_verified` nhưng `edit_type = 'untouched'` → cả hai đều còn `0` mẫu `M/R_edit`.

## Giới hạn (Threats to Validity)
- Quy mô rất nhỏ và thưa (`99` mẫu trải dài `201` sprint, `42` active; `rho_act = 0.24/0.19/0.13`), không tạo đủ cạnh tranh năng lực đội để phân biệt thuật toán lập lịch.
- Đội nhóm là semi-synthetic (`seed = 42`), không suy từ lịch sử `< T0` theo repo.
- Dùng làm **đối chứng lịch sử / quy mô nhỏ**, không dùng làm benchmark chính.
