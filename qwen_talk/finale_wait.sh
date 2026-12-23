sleep 5; for i in $(seq 1 108); do [ -f qwen_talk/round$1.json ] && break; [ $i -gt 5 ] && [ ! -s finale.log ] && [ $i -gt 25 ] && break; sleep 1; done; sleep 1
python -c "
s=open('finale.log',encoding='utf-8',errors='replace').read(); print(s[s.find('=== RESULT'):] if 'RESULT' in s else 'NO RESULT '+s[-3000:])"
