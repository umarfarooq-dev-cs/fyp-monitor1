#!/bin/bash

APP_DIR="/home/pfne/fyp-monitor1"

echo "1. Updating app.py to listen on 0.0.0.0..."
sed -i "s/'127.0.0.1'/'0.0.0.0'/g" "$APP_DIR/app.py"

echo "2. Ensuring templates folder is lowercase..."
if [ -d "$APP_DIR/Templates" ] && [ ! -d "$APP_DIR/templates" ]; then
    mv "$APP_DIR/Templates" "$APP_DIR/templates"
fi

echo "3. Creating start_all.sh background runner..."
cat << 'EOF' > "$APP_DIR/start_all.sh"
#!/bin/bash
cd /home/pfne/fyp-monitor1
source venv/bin/activate

# Start Flask Dashboard if not running
if ! pgrep -f "python.*app.py" > /dev/null; then
    HOST=0.0.0.0 PORT=5002 nohup python3 app.py > app.log 2>&1 &
fi

# Start Network Monitor Script if not running
if ! pgrep -f "python.*monitor_db.py" > /dev/null; then
    nohup python3 monitor_db.py > monitor.log 2>&1 &
fi
EOF

chmod +x "$APP_DIR/start_all.sh"

echo "4. Stopping old instances and starting fresh..."
pkill -f "python.*app.py" || true
pkill -f "python.*monitor_db.py" || true
sleep 1
"$APP_DIR/start_all.sh"

echo "5. Setting up Cronjob & .bashrc auto-start..."
(echo "@reboot /home/pfne/fyp-monitor1/start_all.sh"; echo "* * * * * /home/pfne/fyp-monitor1/start_all.sh") | crontab -
sudo service cron start 2>/dev/null || service cron start 2>/dev/null || true
grep -q "start_all.sh" ~/.bashrc || echo "/home/pfne/fyp-monitor1/start_all.sh" >> ~/.bashrc

echo "=========================================="
echo "DONE! Everything is running & auto-started."
echo "Dashboard URL: http://192.168.40.11:5002"
echo "=========================================="
ps aux | grep python3
