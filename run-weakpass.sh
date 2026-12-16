#!/bin/bash
# weakpass_4 先跑，跑完没中自动切 hashmob
# 用法（后台跑，终端不卡住）：
#   nohup bash run-weakpass.sh > /media/data/wordlists/run.log 2>&1 &
# 进度看：tail -f /media/data/wordlists/run.log
# 查结果：hashcat -m 22000 <hc22000> --show
HASH=/media/data/aitools/platform-data/evidence/WIFI-AUTO-1796083881-hs.hc22000
cd /media/data/wordlists || exit 1

echo "== 停模型服务，腾显存 =="
ollama stop local 2>/dev/null
pkill -x strata-host 2>/dev/null
sleep 2
nvidia-smi --query-gpu=memory.used,memory.free --format=csv

echo "== 1/2 weakpass_4（21.9亿条，约90分钟） =="
hashcat -m 22000 "$HASH" weakpass_4.txt --status --status-timer=60

if hashcat -m 22000 "$HASH" --show | grep -q .; then
  echo "== weakpass_4 已破解，见上行结果，不再跑 hashmob =="
  hashcat -m 22000 "$HASH" --show
  exit 0
fi

echo "== weakpass_4 没中，自动切 2/2 hashmob（8429万条，约4分钟） =="
hashcat -m 22000 "$HASH" hashmob.net_2025.user.found --status --status-timer=60
echo "== 全部跑完，最终结果 =="
hashcat -m 22000 "$HASH" --show
