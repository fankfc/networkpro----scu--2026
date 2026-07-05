# Nessus-free 主机漏洞扫描调度程序 v3.0

基于 **Nmap + 内置漏洞特征库**，完全免费、零成本，课程设计作业。

## 核心特点

- **完全免费**: Nmap + 自建漏洞库，无需任何商业授权
- **Web可视化**: Flask Web界面，配置参数、实时进度、结果展示
- **CLI + Web 双模式**: 命令行扫描 / 浏览器操作
- **内置便携Nmap**: 项目自带Nmap，开箱即用

## 安装

```bash
# 安装Python依赖
pip install -r requirements.txt
```

## Web可视化界面

```bash
# 启动Web平台
python web_server.py
# 浏览器打开: http://127.0.0.1:8888
```

- 左侧导航：扫描任务 / 扫描结果
- 配置面板：设定目标IP、线程数、超时
- 实时进度条：扫描过程中动态刷新
- 结果面板：统计卡片 + 漏洞类型分布图 + 详情表格
- 支持在线筛选（风险等级/类型/关键词搜索）
- 一键导出 Text/HTML/Word 报告下载

## 命令行运行

```bash
# 单IP扫描
python nessus_scanner.py -t 192.168.1.100

# CIDR网段 + 导出全部报告
python nessus_scanner.py -t 192.168.1.0/24 --threads 10 --export all -o result

# IP范围 + 仅看高危 + 导出HTML
python nessus_scanner.py -t 192.168.1.1-50 --threads 5 --high-only --export html -o report
```

## 参数

| 参数 | 说明 | 默认 |
|------|------|------|
| `-t` | 目标 (单IP/IP范围/CIDR) | **必需** |
| `--threads` | 并发线程数 | 10 |
| `--timeout` | 单主机超时(秒) | 600 |
| `--export` | text/html/word/all | 不导出 |
| `-o` | 输出路径(不含扩展名) | — |
| `--high-only` | 仅显示高危 | 否 |
| `--no-details` | 不输出详情表格 | 否 |

## 漏洞库覆盖

内置70+条漏洞规则，覆盖:
SSH、HTTP/HTTPS、MySQL、RDP、SMB、FTP、SMTP、DNS、SNMP、Telnet、Redis、MongoDB、Elasticsearch、RPC

单主机通常检出 **50~70 个漏洞**。

## 功能对照

| 要求 | 实现 |
|------|------|
| 单IP/范围/CIDR | ipaddress库解析三种格式 |
| 线程池并发控制 | ThreadPoolExecutor + wait超时 |
| 50+漏洞 | 内置漏洞库70+规则 |
| 高危/中危/低危分级 | Nessus 0-4 → 三级映射 |
| 五大类型分类 | 远程代码执行/弱口令/未授权访问/信息泄露/配置漏洞 |
| 可视化统计 | 控制台表格+统计卡片(含占比) |
| Text报告 | 结构化纯文本 |
| HTML报告 | CSS样式+颜色标注+表格 |
| Word报告 | 标题层级+正式表格排版 |
| 异常处理 | 超时/网络错误/中断全覆盖 |
