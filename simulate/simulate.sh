#!/usr/bin/env bash

# The target defaults to the local web service; pass another URL as the first argument.
TARGET="${1:-http://127.0.0.1:8080}"

echo "=========================================="
echo " Starting Honeypot Attack Simulation"
echo " Target: $TARGET"
echo "=========================================="

# 1. Automated scanner - IP: 45.33.32.156
echo "[1/6] Simulating Automated Scanner (45.33.32.156)..."
for path in "/" "/robots.txt" "/.env" "/backup.zip" "/phpmyadmin" "/admin" "/wp-login.php"; do
  curl -s -o /dev/null -H "X-Forwarded-For: 45.33.32.156" -A "Nikto/2.1.6" "$TARGET$path"
done

# 2. SQL injection probes - IP: 185.220.101.4
echo "[2/6] Simulating SQL Injection Attack (185.220.101.4)..."
curl -s -o /dev/null -G -H "X-Forwarded-For: 185.220.101.4" -A "sqlmap/1.7" \
  --data-urlencode "q=' OR 1=1--" "$TARGET/search"
curl -s -o /dev/null -G -H "X-Forwarded-For: 185.220.101.4" -A "sqlmap/1.7" \
  --data-urlencode "q=' UNION SELECT username, password FROM users--" "$TARGET/search"

# 3. Cross-site scripting probes - IP: 103.21.244.12
echo "[3/6] Simulating XSS Attack (103.21.244.12)..."
curl -s -o /dev/null -G -H "X-Forwarded-For: 103.21.244.12" -A "Mozilla/5.0 (XSS-Bot)" \
  --data-urlencode "q=<script>alert('XSS')</script>" "$TARGET/search"
curl -s -o /dev/null -G -H "X-Forwarded-For: 103.21.244.12" -A "Mozilla/5.0 (XSS-Bot)" \
  --data-urlencode "q=<img src=x onerror=alert(1)>" "$TARGET/search"

# 4. Path traversal probes - IP: 91.132.147.88
echo "[4/6] Simulating Path Traversal (91.132.147.88)..."
curl -s -o /dev/null --path-as-is -H "X-Forwarded-For: 91.132.147.88" -A "curl/8.0" \
  "$TARGET/section/../../../../etc/passwd"
curl -s -o /dev/null --path-as-is -H "X-Forwarded-For: 91.132.147.88" -A "curl/8.0" \
  "$TARGET/item/../../../../etc/shadow"

# 5. Bait login attempts - IP: 198.51.100.77
echo "[5/6] Simulating Brute-Force Login (198.51.100.77)..."
for pass in "123456" "admin" "password" "root" "admin2026" "letmein"; do
  curl -s -o /dev/null -X POST -H "X-Forwarded-For: 198.51.100.77" -A "Hydra/9.4" \
    -d "username=admin&password=$pass" "$TARGET/admin"
done

# 6. Slow human-like visitor - IP: 192.168.1.55
echo "[6/6] Simulating Slow Human-like Visitor (192.168.1.55)..."
curl -s -o /dev/null -H "X-Forwarded-For: 192.168.1.55" \
  -A "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0" "$TARGET/"
sleep 1.5
curl -s -o /dev/null -H "X-Forwarded-For: 192.168.1.55" \
  -A "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0"   "$TARGET/section/classic-manuscripts"
sleep 1.5
curl -s -o /dev/null -G -H "X-Forwarded-For: 192.168.1.55" \
  -A "Mozilla/5.0 (X11; Linux x86_64) Firefox/128.0" \
  --data-urlencode "q=Dracula" "$TARGET/search"

echo "=========================================="
echo " Simulation Complete! 23 requests sent."
echo "=========================================="