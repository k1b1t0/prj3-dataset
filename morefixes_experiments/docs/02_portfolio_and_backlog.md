# P2 & P3: Portfolio (`published_date`) & Backlog Features

## 1. P2 — Doi chung Portfolio theo truc NVD `published_date`
| phuong_an              | khung_thoi_gian          |   n_repos |   hist_cves |   sim_cves |   mean_cve_sp | min_max_sp   |   pct_empty_sp |   max_repo_share_pct |
|:-----------------------|:-------------------------|----------:|------------:|-----------:|--------------:|:-------------|---------------:|---------------------:|
| DonNgonNgu_Python_2020 | 2020-01-01 -> 2026-01-06 |        11 |          77 |        295 |          1.88 | 0 - 12       |          32.48 |                28.14 |
| Temporal_Ablation_2024 | 2024-11-04 -> 2025-11-02 |        14 |        1428 |        258 |          9.92 | 1 - 30       |           0    |                17.83 |
| B1_Compact             | 2023-01-01 -> 2023-12-30 |        18 |        1680 |        485 |         18.27 | 2 - 36       |           0    |                18.56 |
| B2_Main                | 2023-01-01 -> 2023-12-30 |        28 |        2110 |        635 |         24.04 | 5 - 41       |           0    |                14.17 |

- **Chot Tier 1 (Zero Look-Ahead):** `B1_Compact` (18 repos, 1680 hist / 485 sim) va `B2_Main` (28 repos, 2110 hist / 635 sim) — `sprint_published = 1..26`, ky lap lich `sprint_discovered = 2..27` (`100%` dong thoa `sprint_planning_date > published_date`).

## 2. P3a — Nguon Rui ro (`ri_moi`, `BETA=0.5`, EPSS PIT + KEV) & Effort Fibonacci
| scenario   |   tasks |   KEV |   CVSS+EPSS_PIT |   CVSS_Only |   ri_moi_mean |   e_i_mean | fib_dist_1_2_3_5_8   |
|:-----------|--------:|------:|----------------:|------------:|--------------:|-----------:|:---------------------|
| B1_Compact |     485 |     0 |             485 |           0 |         0.458 |       2.68 | 7/220/218/40/0       |
| B2_Main    |     635 |     0 |             635 |           0 |         0.453 |       2.68 | 10/287/285/53/0      |

## 3. P3b — Doi chung quy tac `asset_module` (`N=1`, `N=2`, `Monorepo_Strip N=1`, `Monorepo_Strip N=2`)
| scenario   | rule                 |   n_unique_modules |   avg_mod_per_repo |   pct_cves_mod_ge3 |   P_same_mod_given_repo_pct |   pct_root |
|:-----------|:---------------------|-------------------:|-------------------:|-------------------:|----------------------------:|-----------:|
| B1_Compact | N=1                  |                 49 |               2.72 |              94.85 |                       88.18 |       0.62 |
| B1_Compact | N=2                  |                 70 |               3.89 |              91.75 |                       63.22 |       0.62 |
| B1_Compact | Monorepo_Strip (N=1) |                104 |               5.78 |              84.12 |                       30.31 |       0.62 |
| B1_Compact | Monorepo_Strip (N=2) |                138 |               7.67 |              75.05 |                       22.58 |       0.62 |
| B2_Main    | N=1                  |                 70 |               2.5  |              94.49 |                       89.03 |       1.57 |
| B2_Main    | N=2                  |                 97 |               3.46 |              91.34 |                       68    |       1.57 |
| B2_Main    | Monorepo_Strip (N=1) |                134 |               4.79 |              84.41 |                       40.44 |       1.57 |
| B2_Main    | Monorepo_Strip (N=2) |                186 |               6.64 |              74.33 |                       24.86 |       1.57 |

- **Quyet dinh:** Chot **`Monorepo_Strip (N=1)`** (nam trong vung muc tieu `P(same_module | same_repo) in [25%, 55%]` va `pct_cves_mod_ge3 >= 65%`).
