# `nascar-notebooks` — Pipeline & Threats to Validity

## Các bước xử lý (`01_build_nascar.ipynb`)
- Nạp `deduplicated.parquet` (`1,083,073` dòng) + `spotbugs_bug_types.csv`.
- Lọc cảnh báo bảo mật: `Spotbugs` (`SECURITY`, `MALICIOUS_CODE`) và `PMD` (`Security:*`, `HardCodedCrypto`, `InsecureCrypto`, `HardCodedIP`).
- Loại đường dẫn test (`/test/`, `/tests/`, `*test.java`, `*tests.java`).
- Ánh xạ `28` rule bảo mật sang `(CWE, r_i, base_e)` → `PILLAR_01..10`, `e_i` tiền-vá (`{1,2,3,5,8}`).
- Đọc `outputs/nascar_intro_cache.jsonl` để lấy `find_commit` và `find_timestamp` thật (`341 git_blame + 2 git_log_L`, cấm dùng `parent_date`).
- Chọn cửa sổ `26` sprint dày nhất mỗi repo (tie-break căn giữa), gán `sprint_discovered in 1..26` và SLA `0/+1/+2/+3`.
- Hiệu chuẩn `caps = 7.7/10.0/14.5` thuần theo mục tiêu `rho = {0.85, 0.65, 0.45}` (`tight < nominal < relaxed`, không chặn sàn `max_e`).

## Bảng lọc (`drop_counts`)
- `non_security`: **`1,080,896`**; `test_path`: **`362`** → còn `1,815` dòng bảo mật (`343` fixed đã truy vết, `219` trong cửa sổ `26` sprint).

## Cơ chế chống rò rỉ `< T0` / Disjoint
- `teams.json` (`R1_Repo_CWE + Lift`, `K*=4`, `tau=0.50`, `seed=42`) dựng **thuần từ `33` repo rời nhau hoàn toàn** (`884` dòng, **`0%` repo overlap** với `28` repo sim, **không lọc `label == 0`**).
- `capacities` không dò theo `V4_chunk_%`.

## Giới hạn (Threats to Validity)
- Lệch kỹ năng mạnh: `PILLAR_03` chiếm **`90.4%`** (`198/219`, chủ yếu `EI_EXPOSE_REP*`), nên `Team-1` phủ `205/219` (`93.6%`, `rho_act` hiệu dụng riêng `Team-1 = 3.13/2.41/1.66` vs `Team-2/3/4 = 0.087/0.067/0.046`).
- Tập trung cặp đồng sửa: `nacos + OpenPDF` chiếm `696/1,050` (`66.3%`) và top-3 (`+ hertzbeat`) chiếm `868/1,050` (`82.7%`) `gt_pairs`.
- Cửa sổ `26` sprint (`best_s0`) chọn trên tập đã lọc `label == 1`; danh sách `33` `held_out_repos` đã được lưu tường minh trong `outputs/nascar/meta.json` và kiểm chứng bằng `assert` overlap `== 0`.
- `find_commit` truy vết qua `git blame -L` / `git log -L` (không chạy lại SpotBugs từng commit lịch sử).
- Là dữ liệu cảnh báo SAST, không phải CVE.
