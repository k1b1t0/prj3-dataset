import gzip
import tarfile
import json
import time
import os
import pandas as pd

def extract_cvefixes(sql_gz_path='raw/CVEfixes_v1.0.8/Data/CVEfixes_v1.0.8.sql.gz',
                     nvd_tgz_path='raw/CVEfixes_v1.0.8/Data/nvdcve-1.1-2024-07-23.tgz',
                     output_csv='raw/cvefixes_clean.csv'):
    t0 = time.time()
    print("=== BẮT ĐẦU TRÍCH XUẤT CVEFIXES TRỰC TIẾP TỪ NGUỒN GỐC ===")

    # 1. Trích xuất bảng 'fixes' từ SQL dump (cve_id, hash, repo_url)
    print(f"[1/5] Trích xuất bảng 'fixes' từ {sql_gz_path}...")
    fixes = []
    needed_cves = set()
    needed_hashes = set()
    with gzip.open(sql_gz_path, 'rt', errors='ignore') as f:
        for line in f:
            if line.startswith(('INSERT INTO fixes', 'INSERT INTO "fixes"')):
                tokens = line[line.find('(')+1 : line.rfind(')')].split(',')
                if len(tokens) >= 3:
                    cid = tokens[0].strip('\'"')
                    h = tokens[1].strip('\'"')
                    repo = tokens[2].strip('\'"')
                    fixes.append({'cve_id': cid, 'hash': h, 'repo_url': repo})
                    needed_cves.add(cid)
                    needed_hashes.add(h)
            elif 'CREATE TABLE IF NOT EXISTS "commits"' in line:
                break
    print(f"      Đã trích xuất {len(fixes):,} fixes ({len(needed_cves):,} CVEs, {len(needed_hashes):,} commits).")

    # 2. Trích xuất bảng 'commits' từ SQL dump (author_date, lines_added, lines_deleted)
    print(f"[2/5] Trích xuất bảng 'commits' từ {sql_gz_path}...")
    commits_dict = {}
    with gzip.open(sql_gz_path, 'rt', errors='ignore') as f:
        for line in f:
            if line.startswith(('INSERT INTO commits', 'INSERT INTO "commits"')):
                end_part = line.rstrip().rstrip(');')
                tail_tokens = end_part.split(',')[-5:]
                start_tokens = line[:200].split(',')
                commit_hash = start_tokens[0][start_tokens[0].find("'")+1 : start_tokens[0].rfind("'")]
                author_date = start_tokens[3].strip("'")
                try:
                    added = int(float(tail_tokens[0].strip("'")))
                    deleted = int(float(tail_tokens[1].strip("'")))
                except:
                    added, deleted = 0, 0
                commits_dict[commit_hash] = (author_date, added, deleted)
            elif 'CREATE TABLE IF NOT EXISTS "file_change"' in line:
                break
    print(f"      Đã trích xuất {len(commits_dict):,} commits.")

    # 3. Trích xuất metadata CVE từ NVD feeds gốc (cwe_id, cvss3_score, cvss2_score, published_date)
    print(f"[3/5] Trích xuất metadata NVD từ {nvd_tgz_path}...")
    nvd_meta = {}
    with tarfile.open(nvd_tgz_path, 'r:gz') as tar:
        for m in tar.getmembers():
            if m.name.endswith('.json'):
                f = tar.extractfile(m)
                d = json.load(f)
                for item in d.get('CVE_Items', []):
                    cid = item['cve']['CVE_data_meta']['ID']
                    if cid in needed_cves:
                        pub = item.get('publishedDate', '')
                        cwes = []
                        for pt in item['cve'].get('problemtype', {}).get('problemtype_data', []):
                            for desc in pt.get('description', []):
                                val = desc.get('value')
                                if val:
                                    cwes.append(val)
                        cwe = cwes[0] if cwes else None
                        impact = item.get('impact', {})
                        v3 = impact.get('baseMetricV3', {}).get('cvssV3', {}).get('baseScore', None)
                        v2 = impact.get('baseMetricV2', {}).get('cvssV2', {}).get('baseScore', None)
                        nvd_meta[cid] = (cwe, v3, v2, pub)
    print(f"      Đã khớp {len(nvd_meta):,} / {len(needed_cves):,} CVEs từ NVD archive.")

    # 4. Trích xuất đường dẫn file thật từ bảng 'file_change' (Chunked Streaming)
    print(f"[4/5] Quét bảng 'file_change' để lấy đường dẫn thư mục thật từ {sql_gz_path}...")
    SRC_EXTS = ('.c', '.cpp', '.cc', '.h', '.hpp', '.java', '.py', '.php', '.js', '.go', '.rb', '.ts', '.rs')
    commit_to_file = {}
    total_read = 0
    chunk_size = 500 * 1024 * 1024  # 500MB mỗi chunk
    no_new_count = 0
    last_count = 0

    with gzip.open(sql_gz_path, 'rb') as f:
        remainder = b''
        while total_read < 8 * 1024 * 1024 * 1024:  # Tối đa 8GB uncompressed
            chunk = f.read(chunk_size)
            if not chunk:
                break
            total_read += len(chunk)
            data = remainder + chunk
            parts = data.split(b'INSERT INTO file_change VALUES(')
            remainder = parts[-1]
            for p in parts[1:-1]:
                tokens = p[:500].split(b',')
                if len(tokens) >= 5:
                    h = tokens[1].strip(b'\'"').decode('utf-8', errors='ignore')
                    if h in needed_hashes:
                        p_base = tokens[2].strip(b'\'"').decode('utf-8', errors='ignore')
                        p_old = tokens[3].strip(b'\'"').decode('utf-8', errors='ignore')
                        p_new = tokens[4].strip(b'\'"').decode('utf-8', errors='ignore')
                        # Ưu tiên path có chứa '/' (đường dẫn thư mục đầy đủ)
                        fn = p_new if ('/' in p_new) else (p_old if ('/' in p_old) else (p_new or p_old or p_base))
                        if fn.strip():
                            if h not in commit_to_file:
                                commit_to_file[h] = fn
                            elif not any(commit_to_file[h].endswith(ext) for ext in SRC_EXTS):
                                if any(fn.endswith(ext) for ext in SRC_EXTS):
                                    commit_to_file[h] = fn
            if len(commit_to_file) == last_count:
                no_new_count += 1
                if no_new_count >= 4:  # Đã qua 2GB mà không thấy commit mới nào thuộc tập quan tâm
                    break
            else:
                no_new_count = 0
                last_count = len(commit_to_file)
            if len(commit_to_file) >= len(needed_hashes):
                break

    print(f"      Đã trích xuất {len(commit_to_file):,} file_path thật ({len(commit_to_file)/len(needed_hashes)*100:.1f}% coverage).")

    # 5. Ghép nối và xuất dữ liệu ra CSV
    print(f"[5/5] Ghép nối và xuất ra {output_csv}...")
    df = pd.DataFrame(fixes)

    # Ghép metadata NVD
    df['cwe_id'] = df['cve_id'].map(lambda cid: nvd_meta.get(cid, (None, None, None, ''))[0])
    df['cvss3_score'] = df['cve_id'].map(lambda cid: nvd_meta.get(cid, (None, None, None, ''))[1])
    df['cvss2_score'] = df['cve_id'].map(lambda cid: nvd_meta.get(cid, (None, None, None, ''))[2])
    df['score'] = df['cvss3_score'].fillna(df['cvss2_score'])
    df['published_date'] = df['cve_id'].map(lambda cid: nvd_meta.get(cid, (None, None, None, ''))[3])
    df['publish_date'] = df['published_date']

    # Ghép commits
    df['author_date'] = df['hash'].map(lambda h: commits_dict.get(h, ('', 0, 0))[0])
    df['lines_added'] = df['hash'].map(lambda h: commits_dict.get(h, ('', 0, 0))[1])
    df['lines_deleted'] = df['hash'].map(lambda h: commits_dict.get(h, ('', 0, 0))[2])

    # Chuẩn hóa project từ repo_url
    df['project'] = df['repo_url'].astype(str).map(lambda u: u.rstrip('/').split('/')[-1])

    # Gán file_path thật, nếu commit nào không tìm thấy file thì fallback {project}_root
    def resolve_file_path(row):
        h = str(row['hash'])
        proj = str(row['project'])
        if h in commit_to_file and commit_to_file[h].strip():
            return commit_to_file[h].strip()
        return f"{proj}_root"

    df['file_path'] = df.apply(resolve_file_path, axis=1)

    # Lưu ra CSV
    df.to_csv(output_csv, index=False)
    print(f"=== HOÀN TẤT TRÍCH XUẤT trong {time.time()-t0:.2f} giây! ===")
    print(f"File kết quả: {output_csv} ({len(df):,} dòng)")

if __name__ == '__main__':
    extract_cvefixes()
