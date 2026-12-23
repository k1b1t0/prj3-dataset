# `morefixes-notebooks` — Pipeline & Công thức (`01` → `05`)

## Tham số chốt (`config.py`)
- `FIX_SCORE_MIN = 65`, `T0_DATE = 2023-01-01`, `SIM_END_DATE = 2023-12-30`, `N_SPRINTS = 26`, `SPRINT_DAYS = 14`.
- `W_CVSS = 0.5`, `W_EPSS = 0.5`, `EPSS_BACKWARD_OFFSETS = [0, -1, ..., -7]`.
- `FIB_LEVELS = [1, 2, 3, 5, 8]`, `Q_BASE = [0.20, 0.50, 0.80, 0.95]`, `M_PIL = 5`, `M_REPO = 10`, `Z = {0.0, 0.8416, 1.2816}`.
- `K_STAR = 4`, `SKILL_TAU = 0.50`, `SEED = 42`.

## Quy trình từng notebook & công thức
1. **`01_ingest.ipynb` — Nạp & lọc nhiễu MoreFixes:**
   - Lọc cặp `(cve_id, repo_url)` có `score >= 65`, đủ `commit_hash`, `author`, `committer_date`, `file_path`, `published_date`, `cvss_score` (ưu tiên CVSSv4 → v3 → v2).
   - Loại 6 nhóm file nhiễu `NOISE_GROUPS` (`test`, `lock`, `doc`, `build_config_data`, `non_ext_doc_build`, `i18n_vendor`), tính `churn_clean` trên các file mã nguồn còn lại, ánh xạ CWE → `10` Pillar (`map_cwe_to_pillar_1000` qua `cwec_v4.15.xml`).
2. **`02_portfolio_risk.ipynb` — Chọn danh mục, EPSS PIT & SLA:**
   - `chon_portfolio(...)`: chia `< T0` (`hist`) vs `[T0, SIM_END]` (`sim`), lọc repo thỏa `hist_cves >= min_hist` & `sim_cves >= min_sim`, giới hạn `max_repos` (`18` cho `B1`, `28` cho `B2`) và loại dần repo đầu bảng nếu tỷ trọng vượt `max_share` (`0.20` / `0.16`).
   - `fetch_epss_backward(...)` & `query_epss_api(...)`: gọi API FIRST tại `sprint_planning_date` và chỉ lùi tối đa `7` ngày quá khứ (`epss_actual_date <= sprint_planning_date`).
   - `calc_risk(...)` & `apply_risk_sla(...)`:
     $$r_i = \begin{cases} 1.0 & \text{nếu } \text{KEV}_i = 1 \\ 0.5 \cdot \frac{\text{CVSS}_i}{10} + 0.5 \cdot \text{EPSS\_PCT}^{\text{PIT}}_i & \text{nếu có EPSS PIT} \\ \frac{\text{CVSS}_i}{10} & \text{ngược lại (CVSS\_Only)} \end{cases}$$
     Hạn SLA: `sprint_deadline = sprint_discovered + offset`, với `offset = 1` (`KEV=1` hoặc `CVSS >= 9`), `2` (`>= 7`), `3` (`>= 4`), `4` (`< 4`).
3. **`03_effort_uncertainty.ipynb` — Effort Log-Normal Bayes 3 tầng (`< T0`):**
   - Biến mục tiêu: $y = \ln(1 + \text{churn\_clean})$. Các ngưỡng cắt phân vị `Q_BASE` tính thuần trên tập `< T0` (`y_to_effort` ánh xạ vào `{1,2,3,5,8}`).
   - `fit_bayes_effort(...)` ước lượng hậu nghiệm 3 tầng (`global` → `pillar` → `repo`):
     $$\mu_{\text{pil}} = \frac{n_{\text{pil}}\bar{y}_{\text{pil}} + M_{\text{pil}}\mu_g}{n_{\text{pil}} + M_{\text{pil}}}, \qquad y_{\mu} = \frac{c_r \bar{y}_r + M_{\text{repo}}\mu_{\text{pil}}}{c_r + M_{\text{repo}}}, \qquad y_{\sigma} = \sqrt{\frac{c_r s_r^2 + M_{\text{repo}} v_{\text{pil}}}{c_r + M_{\text{repo}}}}$$
     Từ đó suy ra phân vị dự báo: $e_i^{(p)} = \text{y\_to\_effort}(y_\mu + z_p y_\sigma)$ với $p \in \{50, 80, 90\}$.
4. **`04_teams_capacity.ipynb` — Phân cụm đội & Quét năng lực EDF:**
   - Dựng ma trận kỹ năng đội (`K*=4`, `seed=42`) qua `R1_Repo_CWE + Lift` thuần trên `< T0`; đội $t$ đủ kỹ năng cho pillar $p$ khi $\text{score}_{t,p} = \frac{\text{Lift}_{t,p}}{\text{Lift}_{t,p} + 1} \ge 0.50$.
   - `sweep_edf(...)` & `pick_regimes(...)`: mô phỏng Earliest Deadline First qua 26 sprint (`2..27`) chọn `tight` ($\rho_{\text{mean}} \ge 1.05$, `tardy_%` gần `50%`), `nominal` ($\rho_{\text{mean}} \in [0.85, 1.02]$, `tardy_%` gần `20%`), `relaxed` ($\rho_{\text{mean}} \le 0.75$, `tardy_%` nhỏ nhất).
5. **`05_package.ipynb` — Đóng gói & Kiểm chứng:**
   - `export_scenario(...)` xuất `target/{B1_Compact,B2_Main}/`, `sprint_risk.{parquet,json}`, ghi checksum SHA256 vào `metadata.yaml` và chạy các `assert` ZLA (cấm `epss_actual_date > sprint_planning_date`, cấm `infeasible > 0%`).

## Cơ chế chống rò rỉ `< T0` & Giới hạn
- Mọi ngưỡng cắt `churn`, tham số Bayes (`y_mu`, `y_sigma`), phân cụm đội và ma trận kỹ năng đều tính thuần trước `T0 = 2023-01-01`; EPSS chỉ tra lùi quá khứ.
- **Giới hạn:** dữ liệu CVE công bố có tỷ lệ đồng sửa thấp, không phải chuẩn đối chiếu cho bài toán gom đơn vị khắc phục mới; `0` bản ghi `KEV` trong cửa sổ 2023.
