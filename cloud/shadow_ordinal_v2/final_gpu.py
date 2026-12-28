import json, hashlib, time
import numpy as np
import torch
from curriculum import OUT, Curriculum, load, metrics, sigmoid

def reload():
    report=json.loads((OUT/'curriculum-log.json').read_text(encoding='utf8'))
    model=Curriculum(OUT/'loopguard-530m.pt')
    model.load_delta(OUT/'curriculum-delta.pt')
    return model.cuda().eval(),report

@torch.no_grad()
def main():
    torch.set_num_threads(2)
    net,log=reload()
    assert log['best']['ok'],'No eligible checkpoint'
    x,mask,y=load('final')
    y=y.cpu().numpy()
    results={}
    with torch.autocast('cuda',dtype=torch.bfloat16):
        for loops in (1,2,4):
            cfg=log['calibration'][str(loops)]
            net(x[:192],mask[:192],loops)
            torch.cuda.synchronize()
            start=time.perf_counter()
            raw=torch.cat([net(x[i:i+192],mask[i:i+192],loops)[:,-1] for i in range(0,len(x),192)]).cpu().numpy()
            elapsed=time.perf_counter()-start
            assert np.isfinite(raw).all()
            p=sigmoid(raw/cfg['temperature'])
            res=metrics(y,p,11,cfg['thresholds'])
            res['batchMsPerExample']=1000*elapsed/len(x)
            results[loops]=res
            print(loops,res['review'],res['macro'],res['ok'],flush=True)
    checksums={}
    for key in ['loopguard-530m.pt','curriculum-delta.pt']:
        with (OUT/key).open('rb') as f: checksums[key]=hashlib.file_digest(f,'sha256').hexdigest()
    selected=log['best']['loops']
    assert checksums['loopguard-530m.pt']==json.loads((OUT/'gpu-test.json').read_text())['checkpointSha256']
    summary={'parameters':log['total'],'trainable':log['trainable'],'checkpoint':checksums,'loops':selected,
             'passed':results[selected]['ok'],'results':results,'labels':log['labels']}
    (OUT/'final-report.json').write_text(json.dumps(summary,indent=2,allow_nan=False),encoding='utf8')
    print('selected',selected,'passed',summary['passed'],flush=True)
if __name__=='__main__':main()
