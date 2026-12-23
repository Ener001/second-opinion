for i in $(seq 1 110); do [ -f qwen_talk/round$1.json ] && break; sleep 1; done; python -c "
import json,sys
A=json.load(open('qwen_talk/round$1.json',encoding='utf-8')); print('before low:',sum(a['before']=='low' for a in A),'now low:',sum(a['level']=='low' for a in A),'of',len(A))
for a in A: print(a['before'],'->',a['level'],a['score'],'|',a['technique'],'|',a['command'],a['rules'])"
