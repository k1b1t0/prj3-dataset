# `prj3-dataset-crawl` (`feat/repro-datasets`)

- Kho tái lập `4` bộ dữ liệu cho **Remediation-Unit Scheduling (`project 3`)**, đóng gói sẵn output nhẹ (`backlog.json`, `teams.json`, `meta.json`, cache diff/intro) để chạy offline không cần tải raw nặng.

## So sánh nhanh 4 bộ dữ liệu
| Thư mục | Vai trò | `n` (`fixed`) | Repos | Commits | `%MultiF` | `%LowHitch` (strict / `any>`) | `File F1` | `Mod F1` | `Mod+CWE F1` | Caps (T/N/R) | `rho_act` (T/N/R) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :--- | :--- |
| [`morefixes-notebooks/`](./morefixes-notebooks/) | CVE + EPSS động (`B1_Compact` / `B2_Main`, *không dùng cho `RQ1/RQ2`*) | 485 / 635 | 18 / 28 | 436 / 582 | — | — | — | — | — | 11/13/21 · 12/16/21 | 1.05/0.89/0.55 · 1.27/0.95/0.73 |
| [`techdebt-notebooks/`](./techdebt-notebooks/) | **Chính** (`VULN+BUG` Bản A, `100% full_path`) | 481 (481) | 29 | 211 | 74.43% | 2.14% / 44.29% | 0.8480 | 0.2506 | 0.4987 | 16.6/21.7/31.4 | 0.85/0.65/0.45 |
| [`6repossast-notebooks/`](./6repossast-notebooks/) | Đối chứng SAST lịch sử (nhỏ, thưa) | 99 (99) | 4 | 25 | 87.88% | 3.33% / 13.33% | 0.5611 | 0.2465 | 0.4004 | 8.0/10.0/14.5 | 0.24/0.19/0.13 |
| [`nascar-notebooks/`](./nascar-notebooks/) | **Phụ** (SAST đa công cụ, `File F1` thấp) | 219 (219) | 28 | 66 | 84.93% | 31.58% / 57.89% | 0.3398 | 0.5041 | 0.4814 | 7.7/10.0/14.5 | 0.85/0.65/0.45 |

## Hướng dẫn pull & chạy lại (3 bước)
1. `git checkout feat/repro-datasets`
2. Chạy offline `stats_rq1_rq2.ipynb` trong 3 cụm mới (`techdebt-notebooks`, `6repossast-notebooks`, `nascar-notebooks`):
   `jupyter nbconvert --to notebook --execute --inplace <dir>/stats_rq1_rq2.ipynb`
   *(Với `morefixes-notebooks/`, xem `README.md` và `PIPELINE.md` để chạy lại `01` → `05` từ PostgreSQL hoặc đọc thẳng `target/{B1_Compact,B2_Main}/`.)*
3. Tái lập từ raw (tùy chọn): đặt biến môi trường (`MOREFIXES_DB_URI`, `TECHDEBT_DB_PATH`, `SAST_RAW_JSONL`, `NASCAR_PARQUET_PATH`, `NASCAR_CAT_CSV`, `CWE_XML_PATH`) rồi chạy `01_build_*.ipynb`. Raw nặng (`*.db`, `deduplicated.parquet`, `*.sql.gz`, `*.zip`, `1002_vulnerabilities_backlog.jsonl`, `repos_cache/`) bị chặn trong `.gitignore`.

## Checksum dữ liệu raw (chỉ ghi tham chiếu, không commit)
- `td_V2.db` (`~1.5 GB`, `https://github.com/clowee/The-Technical-Debt-Dataset`): SHA256 `8eb329e5e5690b884b98df824c4b94fc7582c5d610fa3bd12784b1e417b2684e`
- `deduplicated.parquet` (`~49 MB`, NASCAR): SHA256 `8d626515944fb8ef592e5dc1dfacda52e49ca5db1b8f6f7c82c26456a5f3e52d`
- `spotbugs_bug_types.csv` (NASCAR): SHA256 `dd96aa55400c48cc351fd1c9704cb18004108a5899d173a5e20920b425e8956c`
- `1002_vulnerabilities_backlog.jsonl` (`6repossast`): SHA256 `bb391d38a9341d111775c228ba7fab2f69f203dd28273b57bb8b7512e741098c`
