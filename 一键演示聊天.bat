@echo off
chcp 65001 >nul
pushd "%~dp0"
python -X utf8 start_all.py --demo
popd
pause
