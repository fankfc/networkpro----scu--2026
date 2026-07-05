@echo off
cd /d F:\networkpro
echo.
echo   Nessus-free 漏洞扫描平台
echo   ========================
echo.
echo   浏览器打开: http://127.0.0.1:8888
echo   按 Ctrl+C 或关闭此窗口停止服务
echo.
python web_server.py
pause
