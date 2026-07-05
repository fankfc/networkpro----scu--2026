#!/usr/bin/env python3
"""
Nessus-free 漏洞扫描 Web 可视化平台
Flask + REST API + 前端 Dashboard
"""
import sys, os, json, threading, time
from datetime import datetime
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from flask import Flask, render_template, request, jsonify, send_file, Response
from nessus_scanner import (
    parse_targets, ScannerScheduler, generate_text, generate_html, generate_word,
    map_severity, sev_order
)

app = Flask(__name__)

# ─── 全局扫描状态 ──────────────────────────────────
scan_state = {
    'running': False,
    'progress': {'completed': 0, 'total': 0, 'current': '', 'results': {}},
    'results': None,         # 最终结果
    'start_time': None,
    'end_time': None,
    'error': None,
}

# ─── 后台扫描线程 ──────────────────────────────────
def _run_scan(target, threads, timeout):
    """后台线程执行扫描，更新 scan_state。"""
    global scan_state
    try:
        scan_state['running'] = True
        scan_state['start_time'] = datetime.now()
        scan_state['error'] = None

        ips = parse_targets(target)
        total = len(ips)
        scan_state['progress'] = {'completed': 0, 'total': total, 'current': '', 'results': {}}

        # 使用 ScannerScheduler 进行扫描（自动处理 Nmap/降级 切换）
        scheduler = ScannerScheduler(max_workers=threads, timeout=timeout)

        # 在线程池中并发调用 scheduler._scan_one，同时跟踪进度
        from concurrent.futures import ThreadPoolExecutor, as_completed
        with ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {}
            for ip in ips:
                futures[ex.submit(scheduler._scan_one, ip)] = ip

            results = {}
            for future in as_completed(futures):
                ip = futures[future]
                try:
                    r = future.result(timeout=timeout + 30)
                except Exception as e:
                    r = {'ip': ip, 'alive': False, 'success': False,
                         'ports': [], 'vulns': [], 'error': str(e)[:80]}
                results[ip] = r
                scan_state['progress']['completed'] += 1
                scan_state['progress']['current'] = ip
                scan_state['progress']['results'][ip] = {
                    'alive': r['alive'], 'success': r['success'],
                    'ports': len(r['ports']), 'vulns': len(r['vulns']),
                    'error': r.get('error', ''),
                }

        scan_state['results'] = results
        scan_state['end_time'] = datetime.now()

    except Exception as e:
        scan_state['error'] = str(e)
    finally:
        scan_state['running'] = False

# ─── API 路由 ──────────────────────────────────────

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/api/scan/start', methods=['POST'])
def start_scan():
    """启动扫描任务。"""
    if scan_state['running']:
        return jsonify({'ok': False, 'error': '扫描任务正在运行中，请等待完成'})

    data = request.get_json()
    target = data.get('target', '').strip()
    threads = int(data.get('threads', 10))
    timeout = int(data.get('timeout', 600))

    if not target:
        return jsonify({'ok': False, 'error': '请输入目标IP'})

    # 验证目标
    try:
        ips = parse_targets(target)
    except ValueError as e:
        return jsonify({'ok': False, 'error': str(e)})

    scan_state['results'] = None
    scan_state['progress'] = {'completed': 0, 'total': len(ips), 'current': '', 'results': {}}

    t = threading.Thread(target=_run_scan, args=(target, threads, timeout), daemon=True)
    t.start()

    return jsonify({'ok': True, 'total': len(ips), 'message': f'扫描已启动，{len(ips)} 个目标'})

@app.route('/api/scan/status')
def scan_status():
    """获取实时扫描进度。"""
    return jsonify({
        'running': scan_state['running'],
        'progress': scan_state['progress'],
        'start_time': scan_state['start_time'].strftime('%Y-%m-%d %H:%M:%S') if scan_state['start_time'] else None,
        'error': scan_state['error'],
    })

@app.route('/api/scan/results')
def scan_results():
    """获取完整扫描结果。"""
    if not scan_state['results']:
        return jsonify({'ok': False, 'error': '无扫描结果'})

    # 汇总
    all_vulns = []
    alive_count = 0
    for r in scan_state['results'].values():
        if r['alive']:
            alive_count += 1
        all_vulns.extend(r['vulns'])

    sev_c = Counter(v['severity_level'] for v in all_vulns)
    type_c = Counter(v['vuln_type'] for v in all_vulns)
    total = len(all_vulns)

    # 排序
    sorted_vulns = sorted(all_vulns, key=sev_order)

    return jsonify({
        'ok': True,
        'summary': {
            'start_time': scan_state['start_time'].strftime('%Y-%m-%d %H:%M:%S'),
            'end_time': scan_state['end_time'].strftime('%Y-%m-%d %H:%M:%S') if scan_state['end_time'] else '',
            'duration': f"{(scan_state['end_time'] - scan_state['start_time']).total_seconds():.0f}秒" if scan_state['end_time'] else '',
            'total_ips': len(scan_state['results']),
            'alive_hosts': alive_count,
            'total_vulns': total,
            'high': sev_c.get('高危', 0),
            'medium': sev_c.get('中危', 0),
            'low': sev_c.get('低危', 0),
            'high_pct': round(sev_c.get('高危', 0) / total * 100, 1) if total > 0 else 0,
            'medium_pct': round(sev_c.get('中危', 0) / total * 100, 1) if total > 0 else 0,
            'low_pct': round(sev_c.get('低危', 0) / total * 100, 1) if total > 0 else 0,
            'type_count': dict(type_c.most_common()),
        },
        'vulnerabilities': [{
            'ip': v['ip'], 'port': v['port'], 'protocol': v['protocol'],
            'plugin_name': v['plugin_name'], 'plugin_family': v['plugin_family'],
            'severity': v['severity'],
            'severity_level': v['severity_level'],
            'vuln_type': v['vuln_type'],
            'description': v['description'][:200],
            'solution': v.get('solution', '')[:200],
            'cve': v.get('cve', []),
        } for v in sorted_vulns],
    })

@app.route('/api/export/<fmt>')
def export_report(fmt):
    """导出报告（从扫描结果生成）。"""
    if not scan_state['results']:
        return jsonify({'ok': False, 'error': '无扫描结果可导出'})

    all_vulns = []
    alive_count = 0
    for r in scan_state['results'].values():
        if r['alive']: alive_count += 1
        all_vulns.extend(r['vulns'])

    sev_c = Counter(v['severity_level'] for v in all_vulns)
    type_c = Counter(v['vuln_type'] for v in all_vulns)
    total = len(all_vulns)

    stats = {
        'total': total,
        'high': sev_c.get('高危', 0), 'medium': sev_c.get('中危', 0), 'low': sev_c.get('低危', 0),
        'high_pct': sev_c.get('高危', 0) / total * 100 if total > 0 else 0,
        'medium_pct': sev_c.get('中危', 0) / total * 100 if total > 0 else 0,
        'low_pct': sev_c.get('低危', 0) / total * 100 if total > 0 else 0,
        'type_count': type_c,
        'sorted_vulns': sorted(all_vulns, key=sev_order),
    }
    rd = {
        'start_time': scan_state['start_time'].strftime('%Y-%m-%d %H:%M:%S'),
        'end_time': scan_state['end_time'].strftime('%Y-%m-%d %H:%M:%S') if scan_state['end_time'] else '',
        'duration_str': f"{(scan_state['end_time'] - scan_state['start_time']).total_seconds():.0f}秒" if scan_state['end_time'] else '',
        'target_spec': '-', 'total_ips': len(scan_state['results']),
        'alive_hosts': alive_count, 'thread_count': '-',
    }

    ext_map = {'text': 'txt', 'html': 'html', 'word': 'docx'}
    ext = ext_map.get(fmt, 'txt')
    out_path = os.path.join(os.path.dirname(__file__), f'scan_report.{ext}')

    generators = {'text': generate_text, 'html': generate_html, 'word': generate_word}
    gen = generators.get(fmt)
    if not gen:
        return jsonify({'ok': False, 'error': f'不支持的格式: {fmt}'})

    try:
        gen(rd, stats, out_path)
        return send_file(out_path, as_attachment=True, download_name=f'vuln_report.{ext}')
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)})

# ─── 启动 ──────────────────────────────────────────
if __name__ == '__main__':
    print(r"""
  _   _  _____ ____  _   _ ____  _   _ ____     __   __   __
 | \ | |/  ___/ ___|| | | |  _ \| \ | / ___|   / /  / /  / /  Web UI
 |  \| |\ `--.\___ \| | | | |_) |  \| \___ \  / /  / /  / /
 | . ` | `--. \___) | |_| |  _ <| |\  |___) |/ /  / /  / /
 |_|\_|\____/|____/ \___/|____/|_| \_|\____/_/  /_/  /_/   漏洞扫描平台
    """)
    print("  访问: http://127.0.0.1:8888\n")
    app.run(host='0.0.0.0', port=8888, debug=False, threaded=True)
