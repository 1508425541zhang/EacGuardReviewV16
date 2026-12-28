"""Offline GPU training. No telemetry collection or production actions."""
import os
os.environ.setdefault("OPENBLAS_NUM_THREADS","1")
import argparse,json,math,time
from pathlib import Path
import numpy as np
import torch
from torch.nn import functional as F
from loop_model import LoopGuard

ROOT=Path(__file__).resolve().parent
OUT=ROOT/'out'
def perf(y,p,t=None):
    if t is None:
        o=np.argsort(-p,kind='stable')
        a=y[o].cumsum()
        f=2*a/np.maximum(1,np.arange(1,len(y)+1)+y.sum())
        f[:-1][p[o[:-1]]==p[o[1:]]]=-1
        t=float(p[o[f.argmax()]])
    m=p>=t
    tp=int(y[m].sum())
    return dict(threshold=t,n=len(y),tp=tp,fp=int(m.sum())-tp,fn=int(y.sum())-tp,
                precision=tp/max(1,int(m.sum())),recall=tp/max(1,int(y.sum())),
                f1=2*tp/max(1,int(y.sum()+m.sum())),reviewRate=float(m.mean()))

@torch.no_grad()
def score(model,x,mask,batch,loops=4):
    model.eval()
    pred=[]
    torch.cuda.synchronize()
    start=time.perf_counter()
    with torch.autocast('cuda',dtype=torch.bfloat16):
        for i in range(0,len(x),batch):
            pred.append(model(x[i:i+batch],mask[i:i+batch],loops).sigmoid())
    a=torch.cat(pred).cpu().numpy()
    assert np.isfinite(a).all()
    return a,1000*(time.perf_counter()-start)/len(x)

def main(args):
    assert torch.cuda.is_available() and torch.cuda.is_bf16_supported()
    torch.manual_seed(7021)
    torch.set_num_threads(2)
    torch.set_float32_matmul_precision('high')
    with np.load(OUT/'tokens.npz') as d:
        x,m,y,drop,vx,vm,vy=[torch.from_numpy(d[k]).cuda() for k in
             ['train_x','train_mask','train_y','train_drop','val_x','val_mask','val_y']]
    vy=vy.cpu().numpy()
    model=LoopGuard().cuda()
    n=sum(p.numel() for p in model.parameters() if p.requires_grad)
    assert 520000000<n<540000000
    print('PyTorch',torch.__version__,torch.cuda.get_device_name(),'trainable',n,'batch',args.batch,flush=True)
    opt=torch.optim.AdamW(model.parameters(),lr=2e-5,weight_decay=.01,fused=True)
    steps=math.ceil(len(x)/args.batch)*args.epochs
    warm=max(5,steps//12)
    start=time.perf_counter()
    history=[]
    best=-1
    step=0
    for epoch in range(args.epochs):
        model.train()
        order=torch.randperm(len(x),device='cuda')
        total=0
        for ids in order.split(args.batch):
            step+=1
            lr=2e-5*min(1,step/warm)*(.15+.85*(.5+.5*math.cos(math.pi*max(0,step-warm)/(steps-warm))))
            opt.param_groups[0]['lr']=lr
            opt.zero_grad(set_to_none=True)
            mask=m[ids]&~(drop[ids]&(torch.rand_like(m[ids],dtype=torch.float32)<.16))
            with torch.autocast('cuda',dtype=torch.bfloat16):
                logits=model(x[ids],mask,4)
                target=y[ids,None].expand_as(logits)
                loss=F.binary_cross_entropy_with_logits(logits,target)
            loss.backward()
            if step==1:
                assert all(p.grad is not None for p in model.parameters() if p.requires_grad)
            norm=torch.nn.utils.clip_grad_norm_(model.parameters(),1.0,foreach=True)
            if not torch.isfinite(norm):raise ValueError('non-finite gradient')
            opt.step()
            total+=float(loss.detach())*len(ids)
            if step<=3 or step%40==0:
                print('step',step,'/',steps,'loss',round(loss.item(),5),'seconds',round(time.perf_counter()-start,2),
                      'peak GiB',round(torch.cuda.max_memory_allocated()/2**30,2),flush=True)
        opt.zero_grad(set_to_none=True)
        pred,ms=score(model,vx,vm,args.batch)
        metrics=[perf(vy,pred[:,i-1])|{'loops':i} for i in (1,2,4)]
        # Favor lower latency for effectively tied validation results.
        top=max(r['f1'] for r in metrics)
        pick=next(r for r in metrics if r['f1']>=top-.001)
        history.append(dict(epoch=epoch+1,loss=total/len(x),validation=metrics,ms=ms))
        print(history[-1],flush=True)
        if pick['f1']>best:
            best=pick['f1']
            state={key:v.detach().cpu() for key,v in model.state_dict().items()}
            torch.save(state,OUT/'loopguard-530m.pt')
            del state
            selected=pick|{'epoch':epoch+1}
        info=dict(device=torch.cuda.get_device_name(),torch=torch.__version__,parameters=n,totalSteps=step,
                  heads=model.heads_summary(),batch=args.batch,train=len(x),validation=len(vy),
                  peakGiB=torch.cuda.max_memory_allocated()/2**30,seconds=time.perf_counter()-start,history=history,selected=selected)
        (OUT/'gpu-training.json').write_text(json.dumps(info,indent=2,allow_nan=False),encoding='utf8')
if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--batch',type=int,default=96)
    parser.add_argument('--epochs',type=int,default=1)
    main(parser.parse_args())
