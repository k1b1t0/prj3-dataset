import re
import pandas as pd
import xml.etree.ElementTree as ET
from collections import defaultdict

# ==============================================================================
# PHẦN 1: ÁNH XẠ THEO OWASP TOP 10 (2021) - VIEW CWE-1344
# ==============================================================================

# Bảng tra cứu CWE về OWASP Top 10 (2021)
CWE_TO_OWASP_01_10 = {
    # 01: Broken Access Control (CWE-1345)
    "22": "01", "284": "01", "352": "01", "377": "01", "552": "01", "862": "01", "863": "01",
    
    # 02: Cryptographic Failures (CWE-1346)
    "310": "02", "319": "02", "326": "02", "327": "02", "328": "02", "330": "02", "338": "02", "916": "02",
    
    # 03: Injection (CWE-1347)
    "20": "03", "74": "03", "77": "03", "78": "03", "79": "03", "89": "03", "94": "03", "113": "03", "134": "03", "176": "03",
    
    # 04: Insecure Design (CWE-1348)
    "209": "04", "215": "04", "235": "04", "256": "04", "311": "04", "362": "04", "489": "04", "501": "04", "807": "04",
    
    # 05: Security Misconfiguration (CWE-1349)
    "15": "05", "16": "05", "611": "05", "614": "05", "942": "05", "1004": "05",
    
    # 06: Vulnerable and Outdated Components (CWE-1352)
    "1104": "06",
    
    # 07: Identification and Authentication Failures (CWE-1353)
    "259": "07", "287": "07", "295": "07", "346": "07", "384": "07", "798": "07",
    
    # 08: Software and Data Integrity Failures (CWE-1354)
    "494": "08", "502": "08", "915": "08",
    
    # 09: Security Logging and Monitoring Failures (CWE-1355)
    "200": "09", "532": "09",
    
    # 10: Server-Side Request Forgery (SSRF) (CWE-1356)
    "918": "10"
}

def map_cwe_to_owasp(cwe_val):
    """
    Nhận vào CWE (str, int, hoặc list/tuple)
    Trả về mã '01' - '10' theo OWASP Top 10 (2021)
    Trả về None nếu không map được hoặc khuyết
    """
    if cwe_val is None:
        return None
    
    # Nếu là list/tuple, lấy phần tử hợp lệ đầu tiên
    if isinstance(cwe_val, (list, tuple)):
        for item in cwe_val:
            res = map_cwe_to_owasp(item)
            if res is not None:
                return res
        return None
    
    # Trích xuất số ID (ví dụ: 'CWE-79' -> '79')
    match = re.search(r'\d+', str(cwe_val))
    if not match:
        return None
        
    cwe_id = match.group(0)
    return CWE_TO_OWASP_01_10.get(cwe_id, None)


# ==============================================================================
# PHẦN 2: ÁNH XẠ THEO MITRE CWE-1000 (10 TRỤ CỘT / PILLARS)
# ==============================================================================

# 1. Khởi tạo đồ thị cây MITRE CWE-1000 từ XML
import os
xml_path = 'cwec_v4.15.xml'
if not os.path.exists(xml_path):
    # Thử tìm ở thư mục cha nếu được gọi từ thư mục con (ví dụ: draft/)
    parent_path = os.path.join(os.path.dirname(__file__), 'cwec_v4.15.xml')
    if os.path.exists(parent_path):
        xml_path = parent_path

tree = ET.parse(xml_path)
root = tree.getroot()
ns = {'cwe': 'http://cwe.mitre.org/cwe-7'}

# Map 10 Trụ cột thành mã từ '01' đến '10'
PILLAR_TO_CODE = {
    '284': '01',  # Access Control
    '435': '02',  # Interaction Between Entities
    '664': '03',  # Resource Lifecycle & Memory
    '682': '04',  # Calculation
    '691': '05',  # Control Flow
    '693': '06',  # Protection Failure
    '697': '07',  # Comparison
    '703': '08',  # Check/Handling
    '707': '09',  # Neutralization / Injection
    '710': '10'   # Coding Standards
}

# Đồ thị ChildOf
parent_map_1000 = defaultdict(list)
for w in root.findall('.//cwe:Weakness', ns):
    wid = w.get('ID')
    for rw in w.findall('.//cwe:Related_Weakness', ns):
        if rw.get('Nature') == 'ChildOf' and rw.get('View_ID') == '1000':
            parent_map_1000[wid].append(rw.get('CWE_ID'))

def map_cwe_to_pillar_1000(cwe_val):
    """
    Nhận vào CWE (str, int, hoặc list/tuple)
    Trả về mã '01' - '10' theo 10 Trụ cột MITRE CWE-1000
    Trả về None nếu không map được hoặc khuyết
    """
    if cwe_val is None:
        return None
    
    if isinstance(cwe_val, (list, tuple)):
        for item in cwe_val:
            res = map_cwe_to_pillar_1000(item)
            if res is not None:
                return res
        return None
        
    match = re.search(r'\d+', str(cwe_val))
    if not match:
        return None
    cwe_id = match.group(0)

    if cwe_id in PILLAR_TO_CODE:
        return PILLAR_TO_CODE[cwe_id]

    # Duyệt ngược lên đỉnh cây CWE-1000
    visited = set()
    queue = [cwe_id]
    while queue:
        curr = queue.pop(0)
        if curr in visited:
            continue
        visited.add(curr)
        for parent in parent_map_1000.get(curr, []):
            if parent in PILLAR_TO_CODE:
                return PILLAR_TO_CODE[parent]
            queue.append(parent)
            
    return None

