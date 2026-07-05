@echo off
cd /d F:\networkpro
echo.
echo   Nessus-free 漏洞扫描 - 命令行模式
echo   ==================================
echo.
set /p TARGET="请输入目标IP (如 192.168.1.0/24): "
echo.
python nessus_scanner.py -t %TARGET% --threads 10 --export all -o scan_result
echo.
echo   扫描完成！报告已生成在当前目录。
pause
