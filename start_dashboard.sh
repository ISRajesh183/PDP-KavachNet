echo '{"alerts":[],"stats":{"forwarded":0,"attacks":0,"dropped":0}}' > /home/rajesh/kavachnet/alerts.json
echo "Alert file cleared."
python3 /home/rajesh/kavachnet/dashboard/server.py
