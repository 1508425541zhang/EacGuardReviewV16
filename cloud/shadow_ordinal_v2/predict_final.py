"""Input is a JSON batch of feature matrices from tokens.mjs, no raw identifiers."""
import sys,json,torch
from final_gpu import reload
net,log=reload()
loops=log['best']['loops']
cfg=log['calibration'][str(loops)]
data=json.load(sys.stdin)
if not isinstance(data,list) or not 1<=len(data)<=192:raise ValueError('Batch size')
x=torch.zeros(len(data),8,75)
m=torch.zeros(len(data),8,dtype=torch.bool)
for i,tokens in enumerate(data):
    t=torch.tensor(tokens,dtype=torch.float32)
    if t.ndim!=2 or t.shape[1]!=75 or not 2<=len(t)<=8 or not torch.isfinite(t).all() or t.min()<0 or t.max()>1:
        raise ValueError('Bad sequence')
    x[i,-len(t):]=t
    m[i,-len(t):]=True
with torch.no_grad(),torch.autocast('cuda',dtype=torch.bfloat16):
    logits=net(x.cuda(),m.cuda(),loops)[:,-1]
    scores=(logits/cfg['temperature']).sigmoid().cpu().tolist()
print(json.dumps([{'scores':dict(zip(log['labels'],r)), 'tags':[name for name,p,t in zip(log['labels'],r,cfg['thresholds']) if p>=t],
                   'loops':loops,'enforce':False} for r in scores],allow_nan=False))
