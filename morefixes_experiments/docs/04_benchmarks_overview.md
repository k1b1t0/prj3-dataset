# P6: Tong quan 5 Bo Benchmark Da Kich ban (Zero Look-Ahead, `sp 2..27`)

| scenario_id      | tier                |   teams |   repos |   tasks |   infeasible_pct |   skill_coverage_ratio |   demand_elig_ratio |   demand_mean_sp |   demand_max_sp | cap_tight_nom_rel   |
|:-----------------|:--------------------|--------:|--------:|--------:|-----------------:|-----------------------:|--------------------:|-----------------:|----------------:|:--------------------|
| B1_Compact       | Tier_1_Empirical    |       4 |      18 |     485 |                0 |                  0.389 |               0.375 |            50.04 |              99 | 11/15/18            |
| B2_Main          | Tier_1_Empirical    |       4 |      28 |     635 |                0 |                  0.425 |               0.482 |            65.54 |             109 | 15/20/23            |
| B3_Enterprise_k2 | Tier_2_Bootstrap_k2 |       8 |      56 |    1270 |                0 |                  0.425 |               0.482 |           131.08 |             190 | 15/20/23            |
| B3_Enterprise_k3 | Tier_2_Bootstrap_k3 |      12 |      84 |    1905 |                0 |                  0.425 |               0.482 |           196.62 |             274 | 15/20/23            |
| B4_Shockwave     | Tier_2_Shockwave    |       4 |      67 |     681 |                0 |                  0.425 |               0.482 |            70.65 |             138 | 15/20/23            |

- **`dynamic_risk_by_sprint.json` & `.parquet`:** `9,946` dong (`670` CVEs x cac sprint `sprint_discovered..27`, EPSS PIT coverage: `100.00%`).

## Cau truc file trong moi thu muc `morefixes_experiments/data/benchmarks/<scenario_id>/`
- `backlog.json` & `backlog.csv`: 20 cot chuan thong nhat (`r_i` thang `[0.0, 1.0]` kem `risk_source`, `e_i`, `skill`, `asset_module`, `sprint_discovered`, `sprint_deadline`, `fixing_info`).
- `teams_tight.json`, `teams_nominal.json`, `teams_relaxed.json` & `teams.json` (`= nominal`).
- `skill_matrix.csv`: Ma tran skill `N x 10` (`F3_Lift_Raw`) dung cho paper/heatmap.
- `metadata.yaml`: Chi so `skill_coverage_ratio` / `demand_elig_ratio`, `demand_sp`, `capacity_regimes`, va ma kiem tra SHA-256.
