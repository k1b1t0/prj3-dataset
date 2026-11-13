# prj3-dataset-crawl

---

## 1. Benchmark Datasets


1. **Manual Crawl (`manual_crawl_backlog.*`)**:
   - Curated dataset crawled from microservice architectures.
   - Total findings: 2,103 vulnerabilities.
2. **MSR 2020 Big-Vul (`msr_backlog.*`)**:
   - C/C++ vulnerabilities extracted from open-source GitHub repositories (https://dl.acm.org/doi/10.1145/3379597.3387501).
   - Total findings: 3,686 vulnerabilities.
3. **CVEfixes (`cvefixes_backlog.*`)**:
   - Multi-language vulnerability dataset (https://arxiv.org/abs/2107.08760).
   - Total findings: 11,984 vulnerabilities.

---

## 2. Standardized Schema Specification

Each dataset is exported in both **JSONL** and **CSV** formats with identical schemas:

```json
{
  "id": 1,
  "title": "CVE-2018-1000851",
  "cwe": "CWE-79",
  "repository": "jenkinsci/jenkins",
  "asset_module": "jenkins/core",
  "r_i": 8.8,
  "e_i": 3,
  "skill": "03",
  "commit_timestamp": 1544458315,
  "sprint_discovered": 1,
  "sprint_deadline": 3,
  "fixing_info": {
    "commit_id": "7df5f56b9c968f",
    "file_path": "core/src/main/java/hudson/model/View.java",
    "lines_added": 12,
    "lines_deleted": 4,
    "churn": 16
  }
}
```

### Field Definitions

| Field | Type | Description |
|---|---|---|
| `id` | Integer | Unique vulnerability finding ID. |
| `title` | String | Vulnerability identifier or CVE code. |
| `cwe` | String / List | Common Weakness Enumeration identifier. |
| `repository` | String | Target repository name or identifier. |
| `asset_module` | String | Microservice or sub-module path. |
| `r_i` | Float | CVSS risk score $[0.1, 10.0]$. |
| `e_i` | Integer | Remediation effort in Fibonacci Story Points $\{1, 2, 3, 5, 8\}$. |
| `skill` | String | Security skill category code (`01` - `10`). |
| `commit_timestamp` | Float / Int | Unix epoch timestamp (in seconds). |
| `sprint_discovered` | Integer | Sprint index where vulnerability is discovered ($a_i$). |
| `sprint_deadline` | Integer | Latest sprint required to remediate ($b_i$). |
| `fixing_info` | Object | *(Optional metadata)* Git fix details (commit, path, churn). |

---

## 3. Metric Formulations & Transformation Rules

### 3.1. Skill Taxonomy Mapping (`CWE -> Skill`)


- **Option 1 (Default - OWASP Top 10 2021)**: [MITRE CWE-1344](https://cwe.mitre.org/data/definitions/1344.html)  
- **Option 2 (Comprehensive Research Concepts - 10 Pillars)**: [MITRE CWE-1000](https://cwe.mitre.org/data/definitions/1000.html)

### 3.2. Risk Score ($r_i$)

- **MSR Big-Vul & CVEfixes**: Utilize native CVSS base scores ($[0.1, 10.0]$)
- **Manual Crawl**: Mapped from the [FIRST CVSS v3.1 Qualitative Severity Rating Scale](https://www.first.org/cvss/v3.1/specification-document#5-Qualitative-Severity-Rating-Scale):
  - `CRITICAL`: $9.5$
  - `HIGH`: $8.0$
  - `WARNING`: $6.5$
  - `MEDIUM`: $6.0$
  - `LOW`: $3.0$
  - `INFO`: $1.5$

### 3.3. Remediation Effort ($H_i$ & $e_i$)

Effort estimation is based on empirical code churn (Kamei et al., *IEEE TSE 2013*):

$$
H_i = 1.0 + 0.8 \cdot \ln(1 + \text{churn})
$$

where $\text{churn} = \text{lines\\_added} + \text{lines\\_deleted}$.

#### Fibonacci Story Point Quantization ($e_i \in \{1, 2, 3, 5, 8\}$)

Using base parameter $e_0 = 1.2$ with geometric threshold intervals:

$$
e_i = \begin{cases}
1 & \text{if } H_i \le e_0 \sqrt{1 \times 2} \approx 1.70\text{h} \\
2 & \text{if } 1.70\text{h} < H_i \le e_0 \sqrt{2 \times 3} \approx 2.94\text{h} \\
3 & \text{if } 2.94\text{h} < H_i \le e_0 \sqrt{3 \times 5} \approx 4.65\text{h} \\
5 & \text{if } 4.65\text{h} < H_i \le e_0 \sqrt{5 \times 8} \approx 7.59\text{h} \\
8 & \text{if } H_i > 7.59\text{h}
\end{cases}
$$

### 3.4. Dynamic Sprints Timeline ($K$)

The release horizon ($K = 15$ sprints) partitions vulnerabilities using their Unix `commit_timestamp` through one of two methods:

1. **Uniform Timeline Cut (Global)**: Sorts all vulnerabilities globally by `commit_timestamp` and cuts into $K$ equal quantiles.
2. **Per-Repository Timeline Cut**: Partitions `commit_timestamp` into $K$ quantiles within each project/repository, preserving individual software development lifecycles.

### 3.5. SLA Deadline Formula ($b_i$)

Remediation deadlines comply with industry security policies (PCI-DSS 6.3.3 / CISA BOD 22-01):

$$
\text{sprint\\_deadline} = \text{sprint\\_discovered} + \Delta(r_i)
$$

where the SLA sprint offset $\Delta(r_i)$ is defined as:

$$
\Delta(r_i) = \begin{cases}
1 & \text{if } r_i \ge 9.0 \quad (\text{Critical}) \\
2 & \text{if } 7.0 \le r_i < 9.0 \quad (\text{High}) \\
3 & \text{if } 4.0 \le r_i < 7.0 \quad (\text{Medium}) \\
4 & \text{if } r_i < 4.0 \quad (\text{Low})
\end{cases}
$$

---

## 4. Quick Start

Manage environment and dependencies using [uv](https://github.com/astral-sh/uv):

```bash
# Sync environment dependencies
uv sync

# Run Jupyter notebooks to inspect or re-export datasets
uv run jupyter lab
```

Each notebook can be executed independently to reproduce the corresponding backlog:
- `gold_silver_data_ingestion.ipynb` $\rightarrow$ `target/manual_crawl_backlog.*`
- `msr_data_ingestion.ipynb` $\rightarrow$ `target/msr_backlog.*`
- `cvefixes_data_ingestion.ipynb` $\rightarrow$ `target/cvefixes_backlog.*`

---

## 5. Directory Structure

```
prj3-dataset-crawl/
├── pyproject.toml                     # uv project configuration
├── README.md                          # Benchmark documentation
├── cwec_v4.15.xml                     # MITRE CWE official taxonomy graph
├── cwe_mapping.py                     # CWE-1344 and CWE-1000 mapper module
├── cvefixes_extract.py                # SQL dump extractor for CVEfixes
├── gold_silver_data_ingestion.ipynb   # Ingestion for Manual Crawl (Train-Ticket & VCC)
├── msr_data_ingestion.ipynb           # Ingestion for MSR 2020 Big-Vul C/C++
├── cvefixes_data_ingestion.ipynb      # Ingestion for CVEfixes Multi-language
├── raw/                               # Raw datasets (CSV, JSON, SQL)
└── target/                            # Standardized output benchmarks
    ├── manual_crawl_backlog.csv
    ├── manual_crawl_backlog.jsonl
    ├── msr_backlog.csv
    ├── msr_backlog.jsonl
    ├── cvefixes_backlog.csv
    └── cvefixes_backlog.jsonl
```
