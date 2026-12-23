# `nascar-notebooks`

- Bộ dữ liệu đối chứng SAST đa công cụ (`SpotBugs SECURITY/MALICIOUS_CODE` + `PMD Security/Crypto/HardCodedIP`), nổi bật với khóa tĩnh `File F1` rất thấp (`0.3398`).
- Đóng gói sẵn `outputs/nascar/` và `outputs/nascar_intro_cache.jsonl` (`343` dòng, đã gắn trường `repo`) để chạy offline `100%`.

## Chạy nhanh (offline, ~2s)
- `jupyter nbconvert --to notebook --execute --inplace stats_rq1_rq2.ipynb`
- Xây lại từ raw: đặt `NASCAR_PARQUET_PATH` (`deduplicated.parquet`, ~49 MB, bị chặn trong `.gitignore`), `NASCAR_CAT_CSV` (`spotbugs_bug_types.csv`), `CWE_XML_PATH`, rồi chạy `01_build_nascar.ipynb`.
- Raw file `deduplicated.parquet`: SHA256 `8d626515944fb8ef592e5dc1dfacda52e49ca5db1b8f6f7c82c26456a5f3e52d`; `spotbugs_bug_types.csv`: SHA256 `dd96aa55400c48cc351fd1c9704cb18004108a5899d173a5e20920b425e8956c`.

## Schema đầu ra (`outputs/nascar/backlog.json`)
| Trường | Kiểu | Miền | Ý nghĩa |
| :--- | :--- | :--- | :--- |
| `id`, `title`, `rule` | `str` | duy nhất | `NASCAR-<repo>-<idx>`, `<tool>:<warning_type>` |
| `repository`, `asset_module`, `file_path` | `str` | rời rạc | Repo, module, đường dẫn tiền-vá |
| `cwe`, `skill` | `str` | `CWE-*`, `PILLAR_01..10` | `28` rule ánh xạ sang Pillar CWE-1000 |
| `r_i`, `c_i`, `e_i` | `float`, `float`, `int` | `[0,1]`, `1.0`, `{1,2,3,5,8}` | Rủi ro theo rule, `c_i=1.0`, SP tiền-vá |
| `s_line`, `e_line` | `int` | `>= 1`, `e_line >= s_line` | Dòng cảnh báo tiền-vá |
| `find_commit`, `find_timestamp` | `str` | SHA, ISO UTC | Truy vết thật qua `git blame -L` / `git log -L` |
| `sprint_discovered`, `sprint_deadline` | `int` | `1..26`, `>= a_i` | Cửa sổ `26` sprint dày nhất/repo + SLA `0/+1/+2/+3` |
| `ground_truth_fix_commit` | `str` | SHA | `commit_sha` khi `label == 1` |

## Số liệu chốt (khớp `stats_rq1_rq2.ipynb`)
| Dataset | `n` | Repos | Commits | ActSp | `%MultiF` | `%MultiC` | `%LowHitch` (strict) | `DLGap` | `%LowHitch` (`any>`) | `%Imp(sk/m)` | `%Imp(all)` | `File P/R/F1` | `Mod P/R/F1` | `Mod+CWE P/R/F1` | Caps (T/N/R) | `rho_act` (T/N/R) |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- | :--- | :--- | :--- |
| `nascar` | 219 | 28 | 66 | 24/26 | 84.93% | 50.00% | 31.58% | 2.00 | 57.89% | 15.15% | 51.52% | 0.9356/0.2076/0.3398 | 0.3443/0.9410/0.5041 | 0.3341/0.8610/0.4814 | 7.7/10.0/14.5 | 0.85/0.65/0.45 |

- `teams.json`: dựng từ **`33` repo rời nhau hoàn toàn** (`884` dòng, `0%` overlap với `28` repo sim).
- Phân bố kỹ năng: `PILLAR_03: 198 (90.4%), PILLAR_05: 7, PILLAR_06: 6, PILLAR_10: 8`.
