# Engineering Specification: MoreFixes Benchmark Dataset Pipeline

**Bài toán:** Multi-Team Vulnerability Sequencing & Sprint Scheduling (Rolling-Horizon)
**Nguồn dữ liệu lõi:** MoreFixes (PostgreSQL `morefixes_pg`), MITRE CWE-1000 (`cwec_v4.15.xml`), FIRST.org EPSS Daily Archive (Point-in-Time + Latest), CISA KEV (kèm mirror GitHub chính thức của CISA khi `cisa.gov` trả HTTP 403)
**Nguyên tắc thiết kế:** Tất định (`seed = 42`), **zero temporal leakage** (chia nhóm & tính skill hoàn toàn trên `history < 2023-01-01`), dùng **`published_date` của NVD** làm trục thời gian chính thức cho `history`/`simulation` và `sprint_discovered` (phản ánh đúng góc nhìn đội bảo mật tiếp nhận CVE sau *coordinated disclosure* và đồng bộ EPSS Point-in-Time), tách biệt 2 tầng benchmark (*Empirical Trace* vs. *Scaled/Stress Suite*) [1, 2].
**Quy tắc code Notebook:** Mỗi bước phân tích tách thành đúng 1 cặp cell (**Cell trên:** chỉ logic xử lý; **Cell dưới:** chỉ in bảng thống kê + biểu đồ), toàn bộ comment trong code viết bằng **tiếng Việt không dấu**, và mọi quyết định đều đi kèm **bảng đối chứng thực nghiệm + chỉ số đánh giá + trích dẫn tài liệu tham khảo**.

---

## Luồng Tổng thể & Bản đồ Cấu trúc Thư mục

```
[MoreFixes PG] + [MITRE CWE-1000] + [FIRST.org EPSS API] + [CISA KEV + Mirror]
      │
      ▼  NB01 (P1): Làm sạch gốc (fixes.score >= 65 + 5 bản vá lọc file_change) ──► clean_corpus.parquet
      ▼  NB02 (P2–P3): Chọn Portfolio & Khung NVD published_date (T0 = 2023-01-01, sp 1..26)
      │               + Tính r'_i (CVSS+EPSS_t+KEV_t), SLA, e_i (code churn->Fib), skill, asset_module
      ▼  NB03 (P4–P5): Quét K ∈ {3..6} + Đối chứng Ghép Team (A1/A2/M2 vs R1) & Skill (F3/F4/F5/F6)
      │               + Neo tải thực tế & Quét Capacity EDF (Full sp 1..26 vs Steady sp 4..26) ──► teams & skill_matrix
      ▼  NB04 (P6): Đóng gói Đa Kịch bản (B1_Compact, B2_Main, B3_Enterprise_k2/k3, B4_Shockwave)
```

Sau khi duyệt Spec này, toàn bộ thử nghiệm cũ (`01`..`07` và các báo cáo `.md` cũ) sẽ được chuyển vào `morefixes_experiments/old/`, dựng mới cấu trúc sạch bên trong `morefixes_experiments/`:

```text
morefixes_experiments/
├── old/                                  # Lưu trữ notebook 01..07 và báo cáo thăm dò cũ
├── docs/
│   └── dataset_engineering_spec.md       # Tài liệu Engineering Spec này
├── notebooks/
│   ├── 01_ingest_and_clean.ipynb         # P1: Lọc gốc + đối chứng 5 bản vá noise filter
│   ├── 02_portfolio_and_backlog.ipynb    # P2 & P3: Chọn B1/B2 (published_date), EPSS/KEV/SLA/Effort/asset_module
│   ├── 03_teams_skills_and_capacity.ipynb# P4 & P5: So sánh A1/A2/M2/R1, F3/F4/F5/F6, quét capacity EDF
│   └── 04_generate_scenarios.ipynb       # P6: Xuất B1_Compact, B2_Main, B3_Enterprise_k2/k3, B4_Shockwave
└── data/
    ├── cache/                            # epss_pit_cache.json, epss_latest_cache.json, cisa_kev_cache.json, clean_corpus.parquet
    └── benchmarks/
        ├── B1_Compact/                   # Small: 5 teams, 18 repos (đối chiếu Exact MILP)
        ├── B2_Main/                      # Medium: 5 teams, 28 repos (Main Empirical)
        ├── B3_Enterprise_k2/             # Scaled k=2: 10 teams, 56 repos
        ├── B3_Enterprise_k3/             # Scaled k=3: 15 teams, 84 repos
        └── B4_Shockwave/                 # Resilience Stress: B2_Main + 2 đợt bão Sprint 8 & 16
```

---

## P1. Data Ingestion & Bộ lọc Làm sạch Gốc (`01_ingest_and_clean.ipynb`)

### 1.1. Lý do chọn MoreFixes & Ngưỡng `fixes.score >= 65`
* **Lý do chuyển từ CVEfixes sang MoreFixes:** CVEfixes v1.0.8 dừng ở giữa năm 2024 và thiếu nhiều commit vá lỗi không gắn trực tiếp trên NVD. MoreFixes hợp nhất thêm GHSA và công cụ **Prospector**, mở rộng độ phủ sang giai đoạn **2023–2025** (khớp với EPSS v3).
* **Vai trò cột `fixes.score`:** Điểm tin cậy do Prospector chấm cho mỗi cặp `(CVE, commit)`. Không lọc (`score >= 0`) có `567,067` dòng / `78,654` CVE (~7.2 commit/CVE, nhiễu cao); lọc **`fixes.score >= 65`** giữ lại `56,259` dòng / `40,942` CVE (~1.37 commit/CVE).

### 1.2. Quy trình lọc 4 bước & 5 bản vá từ kiểm toán 28 repos
1. **Lọc độ tin cậy commit:** `fixes.score >= 65` và `c.committer_date IS NOT NULL`, `c.author IS NOT NULL`.
2. **Hợp nhất `file_path` (Vá lỗi chuỗi `'None'`):**
   ```sql
   file_path = COALESCE(
       NULLIF(NULLIF(TRIM(fc.new_path), ''), 'None'),
       NULLIF(NULLIF(TRIM(fc.old_path), ''), 'None')
   )
   ```
   Loại bỏ dòng nếu `file_path IS NULL` (trước khi vá, chuỗi `'None'` lọt vào với `churn` lên tới `1,098` ở `usememos/memos` và `1,019` ở `torvalds/linux`).
3. **Bộ Regex lọc file nhiễu tường minh (loại trước khi cộng `churn_clean`):**
   * `test`: `(?i)(^|/)(tests?|__tests__|specs?|testing|fixtures?|mocks?|e2e|testdata)/|(\.|_)(test|spec)\.[^/]+$`
   * `lock`: `(?i)(^|/)(package-lock\.json|yarn\.lock|pnpm-lock\.yaml|composer\.lock|Gemfile\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|go\.sum)$`
   * `doc`: `(?i)(^|/)(docs?|documentation|examples?|samples?|man|changelog)/|\.(md|rst|txt|adoc|pdf)$` *(Bỏ `.html`/`.htm` chung để giữ lại template sửa XSS như `airflow/www/templates/airflow/dag.html`; chỉ lọc `.html` trong thư mục doc).*
   * `build_config_data`: `(?i)\.(json|ya?ml|toml|ini|cfg|conf|csv|tsv|po|pot|mo|sql|svg|png|jpe?g|gif|ico|woff2?|ttf|map)$|(?i)(^|/)(pom|build|ivy|checkstyle|pmd|spotbugs)\.xml$|(?i)(^|/)phpunit\.xml(\.dist)?$` *(Bỏ `.xml` chung để cứu lại các UI descriptor/macro thật trong `src/main/resources/**/*.xml` của `xwiki/xwiki-platform`).*
   * `non_ext_doc_build`: `(?i)(^|/)(Doxyfile|00-RELEASENOTES|RELEASENOTES|CHANGELOG|CHANGES|NEWS|HISTORY|AUTHORS|CONTRIBUTORS|LICENSE|COPYING|README|INSTALL|TODO|Makefile(\.am|\.in)?|CMakeLists\.txt|Kconfig|configure\.ac|go\.mod)$`
   * `i18n_vendor`: `(?i)(^|/)LocalStrings[^/]*\.properties$|(?i)(^|/)(translations|locale|locales|i18n|l10n|vendor|third_party|node_modules|dist|build)/|\.min\.(js|css)$|(?i)(^|/)(purify|dompurify|jquery|bootstrap|lodash|moment|chart|select2|ckeditor|tinymce)[^/]*\.js$` *(Giữ nguyên `deps/` vì `redis/redis` có CVE thật trong `deps/lua`).*
4. **Siêu dữ liệu & CWE tường minh:** Giữ các `(cve_id, repo_url)` còn $\ge 1$ dòng `file_change` sạch, có `published_date`, có `cvss` (ưu tiên `cvss4_base_score` $\to$ `cvss3_base_score` $\to$ `cvss2_base_score`, trong đó v3.x chiếm đa số giai đoạn 2023–2025), và có CWE ánh xạ được sang MITRE CWE-1000 (loại `NVD-CWE-noinfo`, `NVD-CWE-Other`, `NULL`) [3, 4].

*Thử nghiệm đối chứng trong NB01:* In bảng phễu retention qua từng bước lọc (`40,942` $\to$ `24,338` ở bản cũ và số liệu mới sau 5 bản vá), bảng tỷ lệ nhiễu theo 5 nhóm regex, và kiểm tra False Negative/False Positive trước và sau 5 bản vá (bộ vá cứu **+22 CVE thật** ở B1/B2 theo mốc `committer_date`, `442 -> 464` và `668 -> 690`).

---

## P2. Chọn Portfolio & Khung Thời gian `published_date` (`02_portfolio_and_backlog.ipynb`)

### 2.1. Virtual Enterprise Portfolio & Trục thời gian NVD `published_date`
* **Tại sao chuyển sang Virtual Enterprise Portfolio:** Lọc 1 Org đơn lẻ (như `apache`) bị lệch nặng về 1 repo và thưa theo sprint. Portfolio đa tầng công nghệ (Systems/Infra + Backend + Web) được chọn theo 3 ràng buộc định lượng:
  1. **Chín muồi lịch sử:** Mỗi repo có đủ CVE trước mốc `T0` (`hist_cves >= 10` cho `B1_Compact`, `>= 5` cho `B2_Main`); loại repo bùng nổ bất thường mới phát sinh (như `openclaw` năm 2026).
  2. **Trần tập trung:** Không repo nào chiếm quá **15%** tổng backlog mô phỏng.
  3. **Liên tục:** **0% sprint trống** trong cửa sổ 26 sprints mô phỏng.
* **Chuyển trục thời gian chính thức sang NVD `published_date`:**
  * Lý do: Ở MoreFixes có **91.16%** CVE mang `committer_date < published_date` do *coordinated disclosure*. Trong vận hành thực tế của đội bảo mật (SOC/AppSec) và đồng bộ điểm EPSS Point-in-Time, CVE chỉ đi vào backlog kể từ khi NVD công bố [2, 3, 12, 13].
  * Phân tách chặt: **`History Window` (`published_date < 2023-01-01`)** chỉ dùng chia team và tính `skill`; **`Simulation Window` (`T0 = 2023-01-01`, 26 sprint $\times$ 14 ngày)** gán `sprint_published = 1..26` theo `published_date`, sau đó đưa vào cổng lập lịch ở **đầu kỳ kế tiếp** (`sprint_discovered = sprint_published + 1`, tức `sp 2..27`), đảm bảo **100% `sprint_planning_date > published_date`** (*zero look-ahead bias*).
  * **Protocol giảm cold-start bias:** Simulator chạy từ Sprint 2 rỗng; báo cáo song song **Full (`sp 2..27`)** và **Steady-state (`sp 5..27`, bỏ 3 sprint đầu)**.

*Thử nghiệm đối chứng trong NB02:* In bảng so sánh portfolio (Đơn ngôn ngữ 2020 vs `S2` 2024 vs `B1_Compact` 18 repos vs `B2_Main` 28 repos) cùng **chỉ số phân bổ lại theo `published_date`** (số `hist_cves`, `sim_cves`, `mean/min/max CVE/sprint`, `% sprint trống`) để cập nhật chính thức so với mốc `committer_date` cũ [2, 3, 5, 6, 7].

---

## P3. Trích xuất Thuộc tính Backlog & Làm giàu EPSS/KEV (`02_portfolio_and_backlog.ipynb`)

### 3.1. Bộ tín hiệu Rủi ro (`ri_moi`), EPSS Point-in-Time, CISA KEV & SLA
* **`cvss_score` (raw) & Điểm rủi ro tổng hợp `ri_moi` / `r_i` (giữ nguyên công thức cũ đã chốt ở `epss_test.ipynb`):**
  * CVSS gốc ưu tiên `cvss4_base_score` $\to$ `cvss3_base_score` $\to$ `cvss2_base_score` $\to$ `5.0`, lưu tại cột `cvss_score`.
  * **`epss_pit_score`, `epss_pit_pct`, `epss_latest_score`, `epss_latest_pct`:** Gọi API chính thức của **FIRST.org EPSS** (`https://api.first.org/data/v1/epss`) tại đúng **`sprint_planning_date`** của `sprint_discovered` (Point-in-Time, fallback tối đa `+3` ngày) và bản Latest, cache vào `morefixes_experiments/data/cache/` [12, 13].
  * **`is_kev` (Point-in-Time):** Tải JSON CISA KEV kèm `User-Agent` hợp lệ (fallback mirror GitHub `cisagov/kev-data` nếu gặp HTTP `403`), gán `is_kev = 1` **chỉ khi** `kev.dateAdded <= sprint_planning_date` [12, 13].
  * Công thức $r'_i(\tau)$ (`ri_moi`) không cần thử nghiệm lại:
    $$r'_i(\tau) = \begin{cases} 1.0 & \text{nếu } \text{is\_kev}_i = 1 \quad (\texttt{risk\_source = "KEV"}) \\ \beta \cdot \frac{\text{cvss\_score}_i}{10} + (1 - \beta) \cdot \text{EPSS\_pct}_i(\tau) & \text{nếu có EPSS PIT tại } \tau \quad (\texttt{risk\_source = "CVSS+EPSS\_PIT"}) \\ \frac{\text{cvss\_score}_i}{10} & \text{ngược lại} \quad (\texttt{risk\_source = "CVSS\_Only"}) \end{cases}$$
    và xuất kèm `r_i = round(ri_moi * 10.0, 2)` để tương thích trực tiếp schema simulator cũ.
* **`sprint_deadline` (Policy-as-Code SLA theo CVSS gốc & KEV [15]):**
  $$\text{sla\_offset}_i = \begin{cases} 1 & \text{nếu } \text{is\_kev}_i = 1 \text{ hoặc } \text{cvss\_score}_i \ge 9.0 \text{ (Critical)} \\ 2 & \text{nếu } 7.0 \le \text{cvss\_score}_i < 9.0 \text{ (High)} \\ 3 & \text{nếu } 4.0 \le \text{cvss\_score}_i < 7.0 \text{ (Medium)} \\ 4 & \text{nếu } \text{cvss\_score}_i < 4.0 \text{ (Low)} \end{cases}, \qquad \text{sprint\_deadline}_i = \text{sprint\_discovered}_i + \text{sla\_offset}_i$$

### 3.2. Effort Proxy (`e_i` — giữ nguyên công thức `code churn` $\to$ Fibonacci cũ, không thử nghiệm lại)
Giữ nguyên công thức đã chốt ở `team_skill_ingestion.ipynb` (tính trên `churn_clean` từng dòng `file_change` sạch sau khi lọc regex, tránh sai số ước lượng SP thủ công [11]):
$$H_i = 1.0 + 0.8 \cdot \ln(1 + \text{churn\_clean}_i), \qquad e_0 = 1.2$$
Ánh xạ $H_i$ sang thang Fibonacci `{1, 2, 3, 5, 8}` qua các ngưỡng điểm trung bình nhân $e_0\sqrt{1\cdot 2}=1.70,\; e_0\sqrt{2\cdot 3}=2.94,\; e_0\sqrt{3\cdot 5}=4.65,\; e_0\sqrt{5\cdot 8}=7.59$.

### 3.3. Nhãn Context Switch (`skill` / CWE Pillar-1000 & `asset_module`)
* **`skill` (`'01'`..`'10'`):** Ánh xạ CWE lên 10 trụ cột MITRE CWE-1000; giảm đa nhãn từ `14.07%` xuống `5.61%`, giải quyết tất định theo thứ tự: Primary CWE $\to$ nút sâu hơn trên cây CWE-1000 $\to$ mã Pillar nhỏ nhất.
* **`asset_module` (chốt `Monorepo_Strip (N=1)` sau đối chứng 4 mức):**
  * **Đối chứng `N=1`, `N=2`, `Monorepo_Strip (N=1)`, `Monorepo_Strip (N=2)`:** Chỉ có **`Monorepo_Strip (N=1)`** (cắt `/src/main/` cho monorepo + prefix đầu đường dẫn khi phần dư còn `/`, rồi lấy 1 cấp thư mục) rơi trọn vào vùng mục tiêu $P(\text{same\_module} \mid \text{same\_repo}) \in [25\%, 55\%]$ (`30.31%` ở `B1`, `40.44%` ở `B2`) đồng thời giữ `pct_cves_mod_ge3 > 84%` (`84.12%` và `84.41%`) cho cơ chế *Context Switching* [10].

---

## P4. Chốt Số Team $K^* = 4$ & Cơ chế Ghép Team (`03_teams_skills_and_capacity.ipynb`)

### 4.1. Nguyên tắc vận hành
Việc chọn số team $K$ và chia nhóm ở P4 chạy hoàn toàn trên **`History Window` (`published_date < 2023-01-01`)** nhằm hình thành hồ sơ năng lực thực nghiệm. Trong quá trình mô phỏng (`sp 1..26`), **không ràng buộc quyền sở hữu repo**: mọi team có `skill(t, s) >= tau` đều được phép xử lý task thuộc mọi repo.

### 4.2. Quét $K \in \{3, 4, 5, 6\}$ & Chốt `K* = 4` với `R1_Repo_CWE_Cluster`
1. **Quét $K \in \{3, 4, 5, 6\}$ trên `history < T0`:** Đo Silhouette, **`skill_coverage_ratio`** và **`demand_elig_ratio`** *(điều chỉnh từ khái niệm Skill Strength / Skill Availability của MSRCPSP [1] sang bối cảnh lập lịch đơn kỹ năng rolling-horizon)*, `mean_pairwise_jaccard`, `elig_load_ratio`, và `infeasible_pct`.
2. **Chốt cứng `N = 4` Scrum teams (`K_STAR = 4`)** dựa trực tiếp trên kết quả thực nghiệm của `B2_Main`:
   - `infeasible_pct = 0.0%` (mọi CVE đều có ít nhất 1 team đủ chuẩn).
   - `silhouette = 0.342` (tách bạch cụm CWE tốt nhất trong các mức đảm bảo cân bằng tải).
   - `avg_elig_teams = 1.93` (`demand_elig_ratio = 0.482`, `skill_coverage_ratio = 0.425`) — tạo không gian phân công không tầm thường.
   - `mean_pairwise_jaccard = 0.176` (chuyên môn hóa rõ rệt giữa 4 team nhưng vẫn có giao thoa san sẻ tải).
   - `elig_load_ratio = 1.21x` (cân bằng tải khả thi tốt nhất; tránh vỡ cân bằng ở `K=3` `3.95x` hoặc `K=5` `3.17x`).
3. **Đối chứng 4 cơ chế tại `K* = 4` (`B2_Main`, `F3_Lift_Raw`, $\tau = 0.50$, không fallback):**
   * `A1_Author_Cluster`: `hist_load_ratio = 23.13x`, `elig_load_ratio = 7.47x` (dồn tải nặng).
   * `A2_Author_Snake`: `skill_std = 0.097`, `elig_load_ratio = 3.59x` (làm phẳng chuyên môn).
   * `M2_Repo_TechStack`: `hist_load_ratio = 13.38x`, `jaccard = 0.357`.
   * **`R1_Repo_CWE_Cluster` (Chốt):** `hist_load_ratio = 4.96x`, `elig_load_ratio = 1.21x`, `jaccard = 0.176`, `skill_std = 0.243`, `infeasible_pct = 0.0%`.

---

## P5. Thử nghiệm & Chốt Ma trận Skill + Hiệu chỉnh Capacity (`03_teams_skills_and_capacity.ipynb`)

### 5.1. Đối chứng 5 họ công thức Skill (Empirical Proxy, KHÔNG fallback)
Các công thức dưới đây đều là **hàm ánh xạ thực nghiệm (*empirical proxy*)** trích xuất ma trận kỹ năng từ lịch sử vá lỗi (`history < 2023-01-01`) sang mô hình lập lịch MSRCPSP/OBF:
* **`F1_CountSat` ($\frac{C}{C+1}, \tau = 0.50$):** Bị loại vì thiên vị quy mô — team chỉ cần $C_{t,s} \ge 1$ ca lịch sử là đạt $0.50$, làm `jaccard` vọt lên `0.704` (`B2_Main`) và `elig_on_p03_p09 = 4.00`.
* **`F3_Lift_Raw` ($\kappa_L = 1.0, \tau = 0.50$) [1, 8, 9] — CHỐT:**
  $$p_{t,s} = \frac{C_{t,s}}{\sum_{s'=1}^{10} C_{t,s'}}, \quad p_{\text{global}, s} = \frac{\sum_{t=1}^{N} C_{t,s}}{\sum_{t,s'} C_{t,s'}}, \quad \text{lift}_{t,s} = \frac{p_{t,s}}{p_{\text{global}, s}}, \quad \text{skill}(t, s) = \frac{\text{lift}_{t,s}}{\text{lift}_{t,s} + 1.0}$$
  Ánh xạ trực tiếp *Relative Skill Level* ($\text{lift} \ge 1.0 \iff \text{skill} \ge 0.50$) trong *OBF* [8], đồng thời cung cấp tầng Breadth và Depth cho *hMSRCPSP* [1, 9]. Trên `B2_Main` đạt `0%` vô nghiệm, `avg_elig_teams = 1.93`, `elig_on_p03_p09 = 2.00`, `jaccard = 0.176`, `elig_load_ratio = 1.21x`.
* **`F4_Lift_Smoothed` ($m \in \{10, 20, 50\}$):** Cho tập team đủ chuẩn giống hệt `F3_Lift_Raw` tại $\tau = 0.50$, nhưng thêm siêu tham số $m$ và khi nâng lên $\tau = 0.55$ bị vọt `elig_load_ratio = 7.49x`.
* **`F5_LogNorm`:** Bị gán điểm tối đa `1.00` cho cột có $\le 2$ ca (`max_score_when_count_le2 = 1.000`).
* **`F6_hMSRCPSP`:** Làm `elig_on_p03_p09 = 4.00` ở cả $\tau = 0.33, 0.67$, vô hiệu hóa ràng buộc kỹ năng (và bị `0.16%` vô nghiệm ở Pillar `07` tại $\tau=0.67$).
* *Giới hạn hiệu lực (Known Caveat):* Hiện tượng *small-sample lift inflation* (`max_score_when_count_le2 = 0.739` trên `B2_Main`, `0.847` trên `B1_Compact`) chỉ ảnh hưởng nhóm Pillar cực hiếm (`02`, `07`, chiếm $<1\%$ backlog).

#### Ma trận Skill $4 \times 10$ đã chốt (`F3_Lift_Raw`, `B2_Main`, dấu `*` là $\ge 0.50$)
| `team_id` | `01` | `02` | `03` | `04` | `05` | `06` | `07` | `08` | `09` | `10` |
|:---|:---|:---|:---|:---|:---|:---|:---|:---|:---|:---|
| `t1` | 0.06 | 0.00 | 0.56* | 0.56* | 0.47 | 0.00 | 0.36 | 0.53* | 0.12 | 0.60* |
| `t2` | 0.74* | 0.00 | 0.17 | 0.00 | 0.16 | 0.76* | 0.00 | 0.00 | 0.82* | 0.04 |
| `t3` | 0.30 | 0.36 | 0.51* | 0.63* | 0.73* | 0.15 | 0.69* | 0.36 | 0.15 | 0.43 |
| `t4` | 0.80* | 0.89* | 0.39 | 0.00 | 0.33 | 0.81* | 0.74* | 0.68* | 0.64* | 0.05 |

### 5.2. Hiệu chỉnh Capacity (`TEAM_CAP_SP`) neo theo tải thực tế & Khảo sát trade-off
Kế thừa ý tưởng khảo sát đường cong trade-off theo mức ngân sách của **VULCON §6.2** [14] (áp dụng cho đa đội bằng cách neo quanh nhu cầu SP trung bình thực tế/sprint chia đều cho $K^*=4$ team, quét bước `1 SP` trên cả **Full `sp 1..26`** và **Steady-state `sp 4..26`**):
* **`B1_Compact`** (`18` repos, `485` sim CVEs): Chốt **`{tight: 11, nominal: 15, relaxed: 18}`** SP/team/sprint ($\rho_{\text{mean}} \in \{1.14, 0.83, 0.69\}$, tỷ lệ trễ EDF Full `55.26% / 0% / 0%`).
* **`B2_Main`** (`28` repos, `635` sim CVEs): Chốt **`{tight: 15, nominal: 20, relaxed: 23}`** SP/team/sprint ($\rho_{\text{mean}} \in \{1.09, 0.82, 0.71\}$, tỷ lệ trễ EDF Full `50.39% / 0% / 0%`).

---

## P6. Đóng gói Đa Kịch bản & Schema Đầu ra (`04_generate_scenarios.ipynb`)

### 6.1. Bộ 4 Kịch bản (5 thư mục benchmark)
| Mã kịch bản | Tầng | Quy mô dự kiến (Teams / Repos) | Cách xây dựng | Mục đích thực nghiệm |
|---|---|---|---|---|
| **`B1_Compact`** | Tier 1 | $K^*$ / 18 (26 sp) | 100% trace thật MoreFixes (`R1`, `T0=2023-01-01`). | Đo *Optimality Gap* với Exact Solver (MILP/CP-SAT) [5, 16]. |
| **`B2_Main`** | Tier 1 | $K^*$ / 28 (26 sp) | 100% trace thật MoreFixes (`R1`, `T0=2023-01-01`). | Thí nghiệm chính so sánh thuật toán với Baselines [7]. |
| **`B3_Enterprise_k2`** | Tier 2 | $2K^*$ / 56 (`sp 2..27`) | **Block-Bootstrap từ `B2` ($k=2$):** Nhân bản cụm ($K^*$ teams + 28 repos) thành `repo__c2`, dịch tiến nhân quả $\Delta s \in \{0, +1, +2\}$ (clip `[2, 27]`), tra lại EPSS PIT/`is_kev`/`ri_moi` tại `sprint_planning_date` mới, nhiễu $\mathcal{N}(0, 0.03)$ lên `skill` (giữ nguyên khả thi). | Đo *scalability* & thời gian chạy cấp bộ phận lớn. |
| **`B3_Enterprise_k3`** | Tier 2 | $3K^*$ / 84 (`sp 2..27`) | **Block-Bootstrap từ `B2` ($k=3$):** Tương tự trên với $k=3$. | Đo *scalability* quy mô tập đoàn. |
| **`B4_Shockwave`** | Tier 2 | $K^*$ / 72 (`sp 2..27` + 2 bão) | Nền `B2_Main`, chèn 2 đợt bão tại **Sprint 8** & **Sprint 16** (bốc mẫu từ CVE thật `CVSS >= 7.0` ngoài `B2` có `published_date` năm 2023 $< \text{sprint\_planning\_date}$, dùng công thức `code churn` $\to$ Fibonacci & `Monorepo_Strip N=1`, tra đủ EPSS PIT tại ngày bão). | Kiểm thử độ bền vững (*resilience*) trước Zero-day / Patch Tuesday lớn [2]. |

### 6.2. Schema Đầu ra Chuẩn (Tương thích 100% Simulator hiện tại)
Mỗi thư mục `morefixes_experiments/data/benchmarks/<scenario_id>/` xuất đồng bộ:
1. **`backlog.csv` & `backlog.jsonl`**: Giữ nguyên **21 cột** chuẩn của `target/team_skill_epss_backlog.{csv,jsonl}`:
   `id`, `title`, `cwe`, `repository`, `asset_module`, `language`, `cvss_score`, `r_i`, `ri_moi`, `is_kev`, `epss_pit_score`, `epss_pit_pct`, `epss_latest_score`, `epss_latest_pct`, `risk_source`, `e_i`, `skill`, `commit_timestamp`, `sprint_discovered`, `sprint_deadline`, `fixing_info` *(object `fixing_info` giữ các trường chuẩn `commit_id, author, file_path, lines_added, lines_deleted, churn` và bổ sung `published_timestamp` để truy vết)*.
2. **`teams_tight.json`, `teams_nominal.json`, `teams_relaxed.json` (và `teams.json` mặc định = `nominal`)**: Giữ nguyên cấu trúc mảng JSON của `target/team_skill_teams.json`:
   `team_id` (`t1..tN`), `name`, `capacity_sp`, `team_size`, `members`, `languages`, `repos`, `skills` (`"01"`..`"10"`).
3. **`skill_matrix.csv`**: Bảng `N x 10` trích từ `teams.json` để đưa trực tiếp vào bảng/biểu đồ trong bài báo.
4. **`metadata.yaml`**: Lưu dấu vết tái lập gồm `scenario_id`, `seed=42`, `T0=2023-01-01`, `time_axis="published_date"`, `sprint_range="2..27"`, số lượng `teams/repos/tasks`, chỉ số cấu trúc (`skill_coverage_ratio`, `demand_elig_ratio`, `mean_pairwise_jaccard`, `elig_load_ratio`, `infeasible_pct`) [1], thống kê `demand_sp` (`mean/median/p90/max`), `capacity_regimes`, và mã SHA-256 checksum của `backlog.csv` và `teams_nominal.json`.
5. **`dynamic_risk_by_sprint.parquet`** (tại `morefixes_experiments/data/benchmarks/`): Bảng tra cứu rủi ro động cho tất cả CVE từ `sprint_discovered..27` (`cve_id`, `sprint`, `sprint_planning_date`, `epss_score`, `epss_pct`, `is_kev`, `ri_moi`, `risk_source`) giúp simulator cập nhật lại rủi ro đầu mỗi sprint cho các task tồn đọng.

---

## Tài liệu Tham chiếu (References)

1. **[MSRCPSP-Dataset]** Snauwaert, J., & Vanhoucke, M. (2022, 2023). *A classification scheme and modular benchmark dataset (MSLIB4) for MSRCPSP with Skill Strength ($SS$) and Skill Availability ($SA$).*
2. **[Deep-VULMAN]** Hore, S., et al. (2023). *Deep VULMAN: A DRL-enabled cyber vulnerability management framework using Discrete Event Simulation (DES) from real CSOC scan data.* Expert Systems With Applications, 221, 119734.
3. **[MKP-BugAssign]** Kashiwa, Y., & Ohira, M. *Multiple Knapsack Problem (MKP) formulation for bug assignment on OSS projects with temporal train/eval split and active-developer filtering.*
4. **[CVE-NVD-Spine]** *Canonical CVE/NVD data spine enriched with CVSS, EPSS, KEV, and validated exploitability preconditions* (`prj3-literature-review`).
5. **[Scrum-GAP]** *Multi-objective MIP, Preemptive Goal Programming, and NSGA-II/SPEA2 for Scrum planning (Generalized Assignment Problem) on real banking IT instances.*
6. **[NCMFSBDP]** *Network Configuration Multi-Factory Scheduling with Batch Delivery Problem (MIP Exact for small instances vs. Metaheuristics for medium–large scale).*
7. **[Decision-Prioritization]** Sevimli Deniz, S., & Koca, M. (2026). *Decision-oriented vulnerability prioritization framework on a 1,406-instance real-world enterprise dataset.* Computers & Security, 170, 105062.
8. **[OBF-10]** Maurer, F., & Ruhe, G. (2010). *Optimized Bug Fixing (OBF): Relative developer skill profiles ($\text{Skill}(d,k)$ centered at $1.0$) and skill-match maximization.* ESEM '10.
9. **[hMSRCPSP]** Snauwaert, J., & Vanhoucke, M. (2023). *Hierarchical Multi-Skill RCPSP (hMSRCPSP) distinguishing Categorical Skills (Breadth/Eligibility) and Hierarchical Skills (Depth/Efficiency).*
10. **[MSRCPSP-Switch]** Tian, Y., et al. (2022). *Multi-Skill RCPSP with sequence-dependent skill-switching costs.* Computers & Industrial Engineering, 167, 107897.
11. **[SP-Empirical]** *Empirical study on Story Point (SP) estimation accuracy showing medium/low correlation between human-estimated SP and actual development time in 93% of Agile projects.*
12. **[PatchTuesday-Scoring]** *Empirical evaluation of inconsistency across vulnerability scoring systems (CVSS, EPSS, KEV) during Patch Tuesday and call for multi-signal operational metrics.*
13. **[VM-Chaining]** *Vulnerability Management Chaining: Two-stage decision-tree prioritization combining threat likelihood (KEV, EPSS) and severity (CVSS).*
14. **[VULCON]** Farris, K. A., Shah, A., Cybenko, G., Ganesan, R., & Jajodia, S. (2018). *VULCON: Mixed-integer/goal programming vulnerability remediation optimization minimizing TVE and TVR with personnel-hours sweep.*
15. **[RiskBridge]** Malkawi & Alhajj (2026). *RiskBridge: Unified, explainable, and compliance-aware vulnerability management pipeline integrating CVSS, EPSS, KEV, and Policy-as-Code SLA deadlines.*
16. **[ADAPT]** *Benchmark methodology combining Exact MILP comparisons on small instances with metaheuristic scalability evaluation on medium–large instances.*
