import os
from pathlib import Path

# Duong dan goc va thu muc luu cache / output (khong duong dan cung)
ROOT_DIR = Path(__file__).resolve().parent.parent
CACHE_DIR = Path(__file__).resolve().parent / "cache"
TARGET_DIR = ROOT_DIR / "target"
CWE_XML = Path(os.environ.get("CWE_XML_PATH", str(ROOT_DIR / "cwec_v4.15.xml")))

# Cau hinh ket noi PostgreSQL va nguong loc MoreFixes
DB_URI = os.environ.get("MOREFIXES_DB_URI", "postgresql+psycopg2://postgres:postgres@localhost:5432/morefixes")
FIX_SCORE_MIN = 65

# Moc thoi gian Zero Look-Ahead va cua so mo phong 26 sprints
T0_DATE = "2023-01-01"
SIM_END_DATE = "2023-12-30 23:59:59"
N_SPRINTS = 26
SPRINT_DAYS = 14

# Tham so chon danh muc repo B1_Compact va B2_Main
B1_MIN_HIST = 10
B1_MIN_SIM = 5
B1_MAX_REPOS = 18
B1_MAX_SHARE = 0.20
B2_MIN_HIST = 5
B2_MIN_SIM = 5
B2_MAX_REPOS = 28
B2_MAX_SHARE = 0.16

# Tham so rui ro KEV / EPSS PIT chi lui ngay qua khu
EPSS_BACKWARD_OFFSETS = [0, -1, -2, -3, -4, -5, -6, -7]
W_CVSS = 0.5
W_EPSS = 0.5

# Tham so Effort Log-Normal Fibonacci va Bayes 3 tang
FIB_LEVELS = [1, 2, 3, 5, 8]
Q_BASE = [0.20, 0.50, 0.80, 0.95]
Q_LIGHT = [0.25, 0.55, 0.85, 0.97]
Q_HEAVY = [0.15, 0.45, 0.75, 0.92]
M_PIL = 5
M_REPO = 10
Z_P50 = 0.0
Z_P80 = 0.8416
Z_P90 = 1.2816

# Tham so doi nhom R1, ma tran ky nang Lift va dai quet EDF
ALL_PILLARS = [f"{i:02d}" for i in range(1, 11)]
K_STAR = 4
SEED = 42
SKILL_TAU = 0.50
B1_CAP_RANGE = range(6, 31)
B2_CAP_RANGE = range(9, 29)
