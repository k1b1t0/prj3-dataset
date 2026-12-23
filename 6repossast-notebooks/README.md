# `6repossast-notebooks`

- Bộ dữ liệu SAST đa công cụ trên `6` repo Java mã nguồn mở (còn `4` repo có bản vá hợp lệ `M/R_edit` sau lọc).
- Đóng gói sẵn `outputs/sast_6repos/`, `outputs/sast_6repos_with_unfixed/`, và `outputs/sast_checkpoints/*.jsonl` (`6` file) để chạy offline `100%`.

## Chạy nhanh (offline, ~2s)
- `jupyter nbconvert --to notebook --execute --inplace stats_rq1_rq2.ipynb`
- Tái lập từ raw JSONL (tùy chọn): đặt `SAST_RAW_JSONL` trỏ tới `1002_vulnerabilities_backlog.jsonl` (SHA256 `bb391d38a9341d111775c228ba7fab2f69f203dd28273b57bb8b7512e741098c`, bị chặn trong `.gitignore`), đặt `CWE_XML_PATH`, rồi chạy `01_build_sast_6repos.ipynb`.

## Schema đầu ra (`outputs/sast_6repos/backlog.json`)
| Trường | Kiểu | Miền | Ý nghĩa |
| :--- | :--- | :--- | :--- |
| `id`, `title` | `str` | duy nhất | Định danh `<repo>-<id>` & tiêu đề cảnh báo |
| `repository`, `asset_module`, `file_path` | `str` | rời rạc | Repo, module, đường dẫn tệp tại `intro_commit` |
| `cwe`, `skill` | `str` | `CWE-*`, `PILLAR_01..10` | CWE & Pillar MITRE CWE-1000 |
| `r_i`, `c_i`, `e_i` | `float`, `float`, `int` | `[0,1]`, `(0,1]`, `{1,2,3,5,8}` | Rủi ro chuẩn hóa, độ tin cậy consensus, SP tiền-vá |
| `sprint_discovered`, `sprint_deadline` | `int` | `>= 1`, `>= a_i` | Trục `14` ngày tương đối theo repo (`42/201` active) |
| `s_line`, `e_line` | `int` | `>= 1`, `e_line >= s_line` | Dòng cảnh báo tại `intro_commit` |
| `ground_truth_fix_commit` | `str\|null` | SHA | Commit sửa lỗi (`null` ở `with_unfixed`) |
| `edit_type`, `fix_verification_tier` | `str` | `M/R_edit`, tier | Loại diff & mức kiểm chứng vá SAST |

## Số liệu chốt (khớp `stats_rq1_rq2.ipynb`)
| Dataset | `n` | Repos | Commits | ActSp | `%MultiF` | `%MultiC` | `%LowHitch` (strict) | `DLGap` | `%LowHitch` (`any>`) | `%Imp(sk/m)` | `%Imp(all)` | `File P/R/F1` | `Mod P/R/F1` | `Mod+CWE P/R/F1` | Caps (T/N/R) | `rho_act` (T/N/R) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- | :--- | :--- |
| `sast_6repos` | 99 | 4 | 25 | 42/201 | 87.88% | 52.00% | 3.33% | 2.00 | 13.33% | 38.46% | 100.00% | 0.7989/0.4324/0.5611 | 0.1557/0.5912/0.2465 | 0.3051/0.5824/0.4004 | 8.0/10.0/14.5 | 0.24/0.19/0.13 |

- `sast_6repos_with_unfixed`: `n = 810` (`99` fixed + `711` unfixed_at_head).
- `4` repo có mẫu sạch: `giraph`, `mall-swarm`, `skywalking`, `train-ticket`.
