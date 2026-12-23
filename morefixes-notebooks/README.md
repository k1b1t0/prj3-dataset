# `morefixes-notebooks`

- Bộ dữ liệu CVE thực tế từ MoreFixes (`B1_Compact`, `B2_Main`) kèm EPSS point-in-time động (`sprint_risk.parquet`), dùng cho bài toán **CVE + EPSS + Effort Bayes** gốc (không dùng cho nhánh Remediation-Unit `RQ1/RQ2`).
- Dataset gốc gồm các CVE và commit sửa, nhưng không có dữ liệu cho commit finding (trong quá khứ sử dụng đây để giả lập finding)

## Chạy nhanh
- Output đã đóng gói sẵn tại `../target/{B1_Compact,B2_Main}/` và `../target/sprint_risk.{parquet,json}`.
- Tái lập từ PostgreSQL MoreFixes: cấu hình `MOREFIXES_DB_URI` và `CWE_XML_PATH`, rồi chạy tuần tự `01_ingest.ipynb` → `05_package.ipynb` (`nbconvert --execute --inplace`).
- Raw nặng (`*.sql.gz`, `*.zip`) bị chặn bởi `.gitignore`.

## Danh sách file đầu ra (`../target/`)
- `B1_Compact/` & `B2_Main/`: `backlog.json`, `backlog.csv`, `teams.json`, `teams_{tight,nominal,relaxed}.json`, `skill_matrix.csv`, `metadata.yaml`.
- `sprint_risk.parquet` & `sprint_risk.json`: bảng rủi ro EPSS động theo sprint (`9,230` dòng, `9` cột: `cve_id`, `sprint`, `sprint_planning_date`, `epss_actual_date`, `epss_score`, `epss_pct`, `is_kev`, `r_i`, `risk_source`).

## Schema `backlog.json`
| Trường | Kiểu | Miền | Ý nghĩa |
| :--- | :--- | :--- | :--- |
| `id`, `title` | `int`, `str` | duy nhất | Định danh dòng & mã `CVE-*` |
| `cwe`, `skill` | `str` | `CWE-*`, `01..10` | Mã CWE & Pillar MITRE CWE-1000 |
| `repository`, `asset_module`, `language` | `str` | rời rạc | Repo, module (`Monorepo_Strip`), ngôn ngữ |
| `cvss_score`, `r_i`, `is_kev` | `float`, `[0,1]`, `{0,1}` | chuẩn hóa | CVSS gốc, rủi ro $r_i$, cờ KEV |
| `epss_pit_score`, `epss_pit_pct`, `risk_source` | `float\|null`, `str` | `[0,1]` | EPSS point-in-time & nguồn tính (`KEV` / `CVSS+EPSS_PIT` / `CVSS_Only`) |
| `epss_latest_score`, `epss_latest_pct` | `float\|null` | `[0,1]` | EPSS mới nhất (chỉ tham chiếu, không dùng lập lịch) |
| `e_i`, `e_i_true`, `e_i_p50/p80/p90` | `int` | `{1,2,3,5,8}` | SP Fibonacci thực & phân vị Bayes 3 tầng |
| `y_mu`, `y_sigma` | `float` | $\mathbb{R}, \mathbb{R}_{>0}$ | Trung bình & độ lệch chuẩn hậu nghiệm $\ln(1+\text{churn})$ |
| `commit_timestamp`, `sprint_discovered`, `sprint_deadline` | `int` | `2..27`, `>= a_i` | Epoch commit vá, sprint phát hiện & hạn SLA |
| `fixing_info` | `object` | JSON | `commit_id`, `author`, `file_path`, `lines_added/deleted`, `churn`, `published_timestamp`, `base_cve_id` |

## Số liệu chốt (`target/{B1_Compact,B2_Main}/metadata.yaml`)
| Kịch bản | `n` | Repos | Sprints | EPSS PIT cov | `e_i` sum | Caps (T/N/R) | `elig_load` | `jaccard` | `infeasible_%` |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- | ---: | ---: | ---: |
| `B1_Compact` | 485 | 18 | 26 (`2..27`) | 483/485 | 1205 | `11 / 13 / 21` | 7.69 | 0.177 | 0.0% |
| `B2_Main` | 635 | 28 | 26 (`2..27`) | 632/635 | 1585 | `12 / 16 / 21` | 1.21 | 0.176 | 0.0% |

- `e_i` dist: `B1_Compact={1:124, 2:146, 3:161, 5:42, 8:12}`, `B2_Main={1:155, 2:198, 3:209, 5:59, 8:14}`.
