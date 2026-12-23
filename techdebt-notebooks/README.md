# `techdebt-notebooks`

- Bộ dữ liệu chính `techdebt_v2` (`VULNERABILITY + BUG` Java, Bản A sạch `LINES_ADDED > 0`), xác minh **`100.0%` `full_path` + `change_type == 'M'`** qua lịch sử Git Apache thật.
- Các đầu ra đóng gói sẵn trong `outputs/`:
  - `outputs/techdebt_git_diff_cache.parquet`: bảng tra cứu `git diff-tree` (`29/29` repo Apache, `11,574` dòng, `157 KB`) dùng để xác minh `full_path` và `change_type` hoàn toàn offline mà không cần clone lại `repos_cache/`.
  - `outputs/techdebt_v2/`: bộ benchmark chính (`n = 481`, chỉ gồm mẫu đã vá sạch theo Bản A) dùng đánh giá lịch sử vá thật và co-fix.
  - `outputs/techdebt_v2_with_unfixed/`: bộ mở rộng gồm cả mẫu `OPEN` (`n = 2,413`, phủ đủ `26/26` sprint) với `c_i < 1.0` ước lượng từ pha `< T0`, dùng mô phỏng lập lịch có bất định.
  - `outputs/techdebt_v2_repos/`: `10` thư mục benchmark cho Top `10` repo độc lập lớn nhất (`index.json` + từng repo).

## Chạy nhanh (offline, ~2s)
- `jupyter nbconvert --to notebook --execute --inplace stats_rq1_rq2.ipynb`
- Tái lập từ DB raw: đặt `TECHDEBT_DB_PATH` trỏ tới `td_V2.db` (`https://github.com/clowee/The-Technical-Debt-Dataset`, SHA256 `8eb329e5e5690b884b98df824c4b94fc7582c5d610fa3bd12784b1e417b2684e`), giữ `RUN_GIT_CLONE = False` (offline `~12s` từ cache parquet) rồi chạy `01_build_techdebt_v2.ipynb`.
- Chỉ bật `RUN_GIT_CLONE = True` nếu muốn clone blobless lại `29` repo Apache vào `repos_cache/` (`.gitignore`d).

## Schema đầu ra (`outputs/techdebt_v2/backlog.json`)
| Trường | Kiểu | Miền | Ý nghĩa |
| :--- | :--- | :--- | :--- |
| `id` | `str` | duy nhất | `TD-<repo>-<key>` |
| `title`, `issue_type`, `rule` | `str` | rời rạc | Mô tả Sonar, `VULNERABILITY/BUG`, `45` rule Java |
| `repository`, `asset_module`, `file_path` | `str` | rời rạc | Repo, module, `full_path` tại `find_commit` |
| `cwe`, `skill` | `str` | `CWE-*`, `PILLAR_01..10` | Rule → CWE → MITRE CWE-1000 Pillar |
| `r_i`, `c_i`, `e_i` | `float`, `float`, `int` | `[0,1]`, `(0,1]`, `{1,2,3,5,8}` | Rủi ro ZLA, `c_i=1.0` (`with_unfixed`: `< T0`), SP tiền-vá |
| `s_line`, `e_line` | `int` | `>= 1`, `e_line >= s_line` | Dòng cảnh báo tại `find_commit` |
| `find_commit`, `find_timestamp` | `str` | SHA, ISO UTC | Commit và thời điểm phát hiện |
| `sprint_discovered`, `sprint_deadline` | `int` | `1..26`, `>= a_i` | Cửa sổ `26` sprint/repo + SLA `0/+1/+2/+3` |
| `ground_truth_fix_commit`, `change_type` | `str\|null`, `str` | SHA, `M/R_edit` | Commit vá (`null` ở `with_unfixed`), loại diff Git thật |

## Số liệu chốt (khớp `stats_rq1_rq2.ipynb`)
| Dataset | `n` (`fixed`) | Repos | Commits | ActSp | `%MultiF` | `%MultiC` | `%LowHitch` (strict) | `DLGap` | `%LowHitch` (`any>`) | `%Imp(sk/m)` | `%Imp(all)` | `File P/R/F1` | `Mod P/R/F1` | `Mod+CWE P/R/F1` | Caps (T/N/R) | `rho_act` (T/N/R) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- | :--- | :--- |
| `techdebt_v2` | 481 (481) | 29 | 211 | 25/26 | 74.43% | 41.71% | 2.14% | 1.33 | 44.29% | 18.18% | 51.14% | 0.8597/0.8366/0.8480 | 0.1453/0.9090/0.2506 | 0.3881/0.6973/0.4987 | 16.6/21.7/31.4 | 0.85/0.65/0.45 |

- `techdebt_v2_with_unfixed`: `n = 2,413` (`481` fixed + `1,932` open), `caps = 83.3/108.9/157.3`, `rho_act = 0.85/0.65/0.45`.
