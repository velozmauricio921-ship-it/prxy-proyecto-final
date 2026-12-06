@echo off
title FEKA KeyAuth Web
set M3SB_KEYAUTH_PORT=8443
set M3SB_DB_PATH=C:\m3sb\m3sb.db
"C:\Program Files\Python311\python.exe" C:\m3sb\scripts\m3sb_keyauth_web.py
