# `techdebt-notebooks` — Pipeline & Threats to Validity

## Các bước xử lý (`01_build_techdebt_v2.ipynb` — chia 9 bước rõ ràng)
- **Bước 1–3 (Cấu hình, CWE-1000 & lọc thô):** nạp `33,870` dòng Java `VULNERABILITY + BUG` (đã loại test/generated/example/non-Java, ánh xạ `45/45` rule).
- **Bước 4–5 (Stage A & Lớp 2 `< T0` tách riêng):** chọn cửa sổ `26` sprint `s0 >= 2` thuần theo mật độ `CREATION_DATE` (tie-break căn giữa); dựng `teams.json` (`R1_Repo_CWE + Lift`, `K*=4`, `tau=0.50`, `seed=42`) và `c_i` Laplace (`alpha=5`, `CLOSE_DATE < T0_repo`, `glob_ci = 0.3334`, raw snapshot = `0.8401`) hoàn toàn từ `df_hist = 8,789` (`31` repo).
- **Bước 6 (Git diff cache):** clone blobless (`--filter=blob:none --no-checkout`) `29/29` repo Apache (`fail = []`), chạy `git diff-tree --no-commit-id --name-status -r -M` trên `648` commit ứng viên (`645` OK, `3` fail) → `outputs/techdebt_git_diff_cache.parquet` (`11,574` dòng, `157 KB`).
- **Bước 7–8 (Stage B — Bản A chuẩn `full_path` & Xuất output):** lọc nhãn tập sim theo từng bước: `no_analysis_pair` → `bulk > 50` → `Move/Rename` → `LINES_ADDED > 0` *(kiểm qua `GIT_COMMITS_CHANGES` — ~78.9% dòng chỉ lưu basename, ~21.1% có `/`)* → khớp **`full_path` chính xác** với `change_type in ('M', 'R_edit')` từ cache parquet → `481/481` (`100.0%`, toàn bộ `change_type = 'M'`); hiệu chuẩn năng lực thuần ZLA theo `rho = {0.85, 0.65, 0.45}`.
- **Bước 9 (Filter Sensitivity / Ablation):** chạy so sánh Bản A (`n=481`, `File F1=0.8480`) với biến thể nới lỏng `+Delete_Ban_B` (`n=883`: `355` `D` + `528` `M`, `26/26` sprint, `File F1=0.6637`, `Mod F1=0.3006`, `Mod+CWE F1=0.5244`) và kiểm chứng số commit thiếu trong cache khi bật `+Move_Rename` (`92`) / `+Bulk_gt50` (`69`).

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
