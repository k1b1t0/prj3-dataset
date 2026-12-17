# P1: Data Ingestion & Lam sach Goc

- Tap sach cuoi cung: **`25,796`** cap `(cve_id, repo_url)` (`25,282` unique CVEs, `6,535` repos).
- Ty le CVE da nhan nhieu Pillar-1000 truoc khi chon tat dinh: `3.15%`.
- Ty le CVE co `committer_date < published_date` (coordinated disclosure): **`93.48%`** — co so chuyen truc thoi gian sang NVD `published_date`.

## 1. Pheu loc du lieu
| buoc_loc                                    |   so_cap_cve_repo |   pct_so_voi_score65 |
|:--------------------------------------------|------------------:|---------------------:|
| (0) Raw fixes (score >= 0)                  |             87482 |               203.76 |
| (a) Tin cay cao (fixes.score >= 65)         |             42933 |               100    |
| (b1) Co commit & file_path hop le (!= None) |             28689 |                66.82 |
| (b2) Con >= 1 file code sau loc nhieu       |             27956 |                65.12 |
| (c) Du published_date & CVSS hop le         |             27887 |                64.95 |
| (d) Co CWE ro rang anh xa CWE-1000          |             25796 |                60.08 |

## 2. Thong ke file nhieu bi loai theo nhom Regex (da va 5 loi)
| nhom_nhieu         |   so_dong |   pct_dong |   tong_churn |   pct_churn |
|:-------------------|----------:|-----------:|-------------:|------------:|
| test               |     18682 |      13.05 |       933843 |       20.83 |
| lock               |       661 |       0.46 |       304528 |        6.79 |
| doc                |      6980 |       4.88 |       223306 |        4.98 |
| build_config_data  |      9914 |       6.93 |       377137 |        8.41 |
| non_ext_doc_build  |      2801 |       1.96 |        27137 |        0.61 |
| i18n_vendor        |      3149 |       2.2  |       154392 |        3.44 |
| TONG_NHIEU (UNION) |     39812 |      27.82 |      1763887 |       39.34 |
| FILE_CODE_SACH     |    103293 |      72.18 |      2720001 |       60.66 |

## 3. So luong CVE sach theo nam `published_date`
|   pub_year |   n_cves |
|-----------:|---------:|
|       2018 |     1648 |
|       2019 |     1696 |
|       2020 |     1775 |
|       2021 |     2237 |
|       2022 |     3211 |
|       2023 |     3306 |
|       2024 |     2116 |
|       2025 |     2287 |
|       2026 |     3044 |
