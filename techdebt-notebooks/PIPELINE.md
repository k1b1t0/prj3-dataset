# `techdebt-notebooks` — Pipeline & Threats to Validity

## Các bước xử lý (`01_build_techdebt_v2.ipynb`)
- **Stage A (chưa lọc hậu-vá):** nạp toàn bộ `33,870` dòng Java `VULNERABILITY + BUG` (đã loại test/generated/example/non-Java, ánh xạ `45/45` rule), chọn cửa sổ `26` sprint `s0 >= 2` thuần theo mật độ `CREATION_DATE` (tie-break căn giữa).
- **Xây Lớp 2 `< T0`:** dựng `teams.json` (`R1_Repo_CWE + Lift`, `K*=4`, `tau=0.50`, `seed=42`) và `c_i` Laplace (`alpha=5`, điều kiện `CLOSE_DATE < T0_repo`, `glob_ci = 0.3334`, raw snapshot = `0.8401`) hoàn toàn từ `df_hist = 8,789` (`31` repo).
- **Git diff cache (chạy 1 lần):** clone blobless (`--filter=blob:none --no-checkout`) `29/29` repo Apache (`fail = []`), chạy `git diff-tree --no-commit-id --name-status -r -M` trên `648` commit ứng viên (`645` OK, `3` fail) → `outputs/techdebt_git_diff_cache.parquet` (`11,574` dòng, `157 KB`).
- **Stage B (Bản A chuẩn `full_path`):** lọc nhãn tập sim bằng `no_analysis_pair`, `bulk > 50`, `Move/Rename`, `LINES_ADDED > 0` *(kiểm qua `GIT_COMMITS_CHANGES` — DB chỉ lưu basename)*, VÀ khớp **`full_path` chính xác** với `change_type in ('M', 'R_edit')` từ cache parquet → `481/481` (`100.0%`, toàn bộ `change_type = 'M'`).
- **Hiệu chuẩn năng lực:** thuần ZLA theo `rho = {0.85, 0.65, 0.45}`, chặn sàn `max_e`, ép `tight < nominal < relaxed`.

## Bảng lọc (`drop_counts`)
- **Stage A (`drop_counts_pre_split`):** `test_path=18,413`, `non_java=4,989`, `generated_path=689`, `example_path=435`.
- **Stage B (`drop_counts_sim_ban_a`):** `sim_lines_added_eq_0_or_missing=13,441`, `sim_bulk_regen_gt50=796`, `sim_move_rename_refactor=304`.

## Cơ chế chống rò rỉ `< T0`
- Không lọc hậu-vá `x_rev` trước khi chọn `s0` và dựng `df_hist`.
- `c_i` dùng `CLOSE_DATE < T0_repo`; `capacities` không dò theo `V4_chunk_%`.

## Giới hạn (Threats to Validity)
- Chỉ gồm mã nguồn Java (`td_V2.db`) và cảnh báo SonarJava (không phải CVE).
- `techdebt_v2_with_unfixed` chịu kiểm duyệt nặng hậu-split (`481/2,413 = 19.9%` verified fixed do `14,541` bản ghi `CLOSED/FIXED` bị loại bởi Bản A).
- `8/10` repo đơn lẻ bị chặn sàn `max_e = 8.0` ở `K*=4` (`santuario` chỉ có `1/26` active sprint).
