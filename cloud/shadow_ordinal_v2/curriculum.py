"""Progressive multilabel training, constrained model selection, independent calibration."""
import hashlib,json,time,math
import numpy as np
import torch
from torch.nn import functional as F
from curriculum_model import Curriculum
from gpu_train import OUT,perf
plan=json.loads((OUT/'label-plan.json').read_text())
rules=plan['standards']
names=plan['labels']
batch=192
def load(name):
    f=OUT/('lesson-'+name+'.bin')
    with f.open('rb') as src:assert hashlib.file_digest(src,'sha256').hexdigest()==plan['files'][name]['sha256']
    a=np.fromfile(f,dtype='<f4').reshape(-1,612)
    return tuple(torch.from_numpy(v).cuda() for v in
        (a[:,12:].reshape(-1,8,75),np.arange(8)[None,:]>=8-a[:,0,None],a[:,1:12]))

@torch.no_grad()
def cache(net,name):
    x,m,y=load(name)
    with torch.autocast('cuda',dtype=torch.bfloat16):
        h=torch.cat([net.cache(x[i:i+batch],m[i:i+batch]).bfloat16() for i in range(0,len(x),batch)])
    return h,m,y

@torch.no_grad()
def evaluate(net,ds,loops=4):
    net.eval()
    h,m,y=ds
    with torch.autocast('cuda',dtype=torch.bfloat16):
        p=torch.cat([net.refine(h[i:i+batch],m[i:i+batch],loops) for i in range(0,len(h),batch)])
    return p.cpu().numpy(),y.cpu().numpy()

def metrics(y,z,cols,thresholds=None):
    table={}
    for j in range(cols):
        keep=y[:,j]>=0
        table[names[j]]=perf(y[keep,j],z[keep,j],None if thresholds is None else thresholds[j])
    r=table['review']
    macro=float(np.mean([l['f1'] for k,l in table.items() if k!='review']))
    ok=bool(r['f1']>=rules['reviewF1'] and r['precision']>=rules['precision'] and r['recall']>=rules['recall'] and macro>=rules['auxMacroF1'])
    return {'ok':ok,'macro':macro,'review':r,'labels':table,'utility':.75*r['f1']+.25*macro}
def sigmoid(z):return 1/(1+np.exp(-np.clip(z,-40,40)))
def save(name,obj):(OUT/name).write_text(json.dumps(obj,indent=2,allow_nan=False),encoding='utf8')

def train():
    torch.manual_seed(173)
    torch.set_num_threads(2)
    start=time.perf_counter()
    net=Curriculum(OUT/'loopguard-530m.pt').cuda()
    params=[p for p in net.parameters() if p.requires_grad]
    opt=torch.optim.AdamW([{'params':[p for p in net.base.parameters() if p.requires_grad]},
                           {'params':net.aux.parameters()}],weight_decay=.01,fused=True)
    report={'labels':names,'trainable':sum(p.numel() for p in params),'total':sum(p.numel() for p in net.parameters()),'rounds':[]}
    print('parameters',report['total'],'trainable',report['trainable'],flush=True)
    valid=cache(net,'validation')
    best=None
    path=OUT/'curriculum-delta.pt'
    def lesson(label,ds,cols,epochs,lr,hard=False):
        nonlocal best
        h,m,y=ds
        weights=torch.ones(len(y),device='cuda')
        if hard:
            pred,_=evaluate(net,ds,2)
            wrong=(torch.from_numpy(pred[:,-1]).cuda()>0)!=(y>.5)
            weights+=((wrong&(y>=0)).float().sum(1)).clamp(max=2)*.6
        active=y[:,:cols]
        pos=(((active==0).sum(0)+1)/((active==1).sum(0)+1)).clamp(.6,4).float()
        pos[0]=1
        for epoch in range(epochs):
            net.train()
            running=0
            for group,base in zip(opt.param_groups,[lr,lr*4]):group['lr']=base/(1+epoch*.3)
            for idx in torch.randperm(len(y),device='cuda').split(128):
                opt.zero_grad(set_to_none=True)
                with torch.autocast('cuda',dtype=torch.bfloat16):
                    z=net.refine(h[idx],m[idx],4)[:,:,:cols]
                    target=active[idx,None].expand_as(z)
                    errs=F.binary_cross_entropy_with_logits(z,target.clamp_min(0),pos_weight=pos,reduction='none')*(target>=0)
                    loss=((errs[:,:,0]+errs[:,:,1:].mean(-1))*weights[idx,None]).mean()
                loss.backward()
                torch.nn.utils.clip_grad_norm_(params,1.,error_if_nonfinite=True)
                opt.step()
                running+=loss.detach().item()*len(idx)
            raw,truth=evaluate(net,valid)
            stages=[metrics(truth,sigmoid(raw[:,k-1]),cols)|{'loops':k} for k in (1,2,4)]
            ranked=max(stages,key=lambda v:(v['ok'],v['utility']-.0001*v['loops']))
            record={'lesson':label,'epoch':epoch+1,'columns':cols,'examples':len(y),'loss':running/len(y),'validation':stages,'pick':ranked['loops']}
            report['rounds'].append(record)
            if cols==11 and (best is None or (ranked['ok'],ranked['utility'])>(best['ok'],best['utility'])):
                best=ranked|{'lesson':label,'epoch':epoch+1}
                net.save_delta(path)
            print(label,epoch+1,'F1',round(ranked['review']['f1'],5),'aux',round(ranked['macro'],5),
                  'pass',ranked['ok'],'loops',ranked['loops'],'elapsed',round(time.perf_counter()-start,1),flush=True)
            save('curriculum-log.json',report)
    first=cache(net,'lesson1')
    lesson('relation_types',first,7,1,5e-5)
    second=cache(net,'lesson2')
    combine=lambda *sets:tuple(torch.cat(t) for t in zip(*sets))
    take=lambda ds,n:tuple(t[:n] for t in ds)
    lesson('object_and_time',combine(second,take(first,2500)),9,1,4e-5)
    third=cache(net,'lesson3')
    lesson('order_and_noise',combine(third,take(second,2500),take(first,2500)),11,2,3e-5)
    replay=cache(net,'replay')
    for i in range(4):
        if best['ok']:break
        net.load_delta(path)
        opt.state.clear()
        lesson('hard_replay_'+str(i+1),combine(replay,take(third,4000),take(second,3000)),11,1,2.5e-5/(1+i*.35),True)
    net.load_delta(path)
    opt.state.clear()
    lesson('fine_tune',combine(cache(net,'tuning'),take(replay,2500)),11,2,7e-6)
    net.load_delta(path)
    # Post-training calibration is fit on its own split. No final-set access here.
    z,y=evaluate(net,cache(net,'calibration'))
    calibrated={}
    for k in (1,2,4):
        logits=z[:,k-1]
        def nll(temp):
            s=logits/temp
            return float((np.logaddexp(0,s)-y*s)[y>=0].mean())
        temp=float(min(np.geomspace(.35,4,81),key=nll))
        result=metrics(y,sigmoid(logits/temp),11)
        calibrated[k]={'temperature':temp,'thresholds':[m['threshold'] for m in result['labels'].values()],
                       'rawNll':nll(1),'nll':nll(temp),'metrics':result}
    report.update(best=best,calibration=calibrated,seconds=time.perf_counter()-start,heads=net.base.heads_summary())
    save('curriculum-log.json',report)
    print('selected',best['lesson'],best['loops'],best['ok'],'temperature',calibrated[best['loops']]['temperature'],flush=True)
if __name__=='__main__':train()
