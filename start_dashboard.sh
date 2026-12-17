echo '{"alerts":[],"stats":{"forwarded":0,"attacks":0,"dropped":0}}' > alerts.json
echo "Alert file cleared."
python3 dashboard/server.py
