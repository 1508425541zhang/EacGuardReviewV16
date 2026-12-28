(() => {
  'use strict';
  const byId = id => document.getElementById(id);
  const nav = [...document.querySelectorAll('button[data-route]')];
  const dialog = byId('confirm');
  const roles = {operator:'操作员',analyst:'分析员',supervisor:'主管',auditor:'审计员',
    system:'系统',unknown:'未认证'};
  const statuses = {open:'待复核',dismissed:'已排除',escalated:'已转审'};
  const reasons = {regular_clicks:'连续规律点击',repeated_actions:'重复动作组合',
    rapid_centers:'快速移动后多次正中靶心',
    repeated_motion:'重复相对移动',primary_motion_lock:'主键与移动集中同帧',
    review:'规则建议复核',restrict:'规则建议限制',enforcement_review:'处置前复核',ban_candidate:'封禁候选',
    false_positive:'误报',needs_review:'需进一步复核'};
  const operations = {me:'身份核对',roles:'角色查询',audit:'审计查询',engine:'引擎查询',
    auto_suspend:'自动限时停权',auto_require_feature:'自动要求心跳核验',
    reviews:'工单查询',resolve:'工单结论',context:'会话查询',account:'账号查询',
    propose:'发起提议',queue:'提议队列',cancel:'取消提议',approve:'通过提议',reject:'驳回提议',
    expire:'提议到期',revoke:'撤销规则',review_open:'创建工单'};
  const outcomes = {success:'成功',duplicate:'重复请求',denied:'已拒绝',failed:'失败',expired:'过期',shadow:'仅记录'};
  const actionNames = {observe:'观察',restrict:'限制',review:'复核',enforcement_review:'处置前复核',
    ban_candidate:'封禁候选'};
  const statusNames = {game_only:'仅游戏数据',collecting:'累积中',ready:'可用',unavailable:'不可用',idle:'待命',
    starting:'启动中',disabled:'未启用',invalid_config:'配置异常',failed:'失败',
    loading:'加载中',pending:'推理中',busy:'繁忙',timeout:'超时',cooldown:'等待重试',
    complete:'完整',partial:'部分缺失',inconsistent:'存在矛盾',ok:'可用',missing:'未提供',invalid:'无效'};
  const text = value => typeof value==='string' ? value.slice(0,180) :
    Number.isFinite(value) ? String(value) : '—';
  const label = (labels,key) => Object.hasOwn(labels,key) ? labels[key] : text(key);
  const time = ms => Number.isSafeInteger(ms) && ms>=0 && ms<8.64e15 ?
    new Date(ms).toLocaleString('zh-CN',{hour12:false}) : '—';
  const list = values => Array.isArray(values) && values.length ? values.map(text).join('、') : '无';
  function element(tag, value, className) {
    const node = document.createElement(tag);
    if (value!==undefined) node.textContent=text(value);
    if (className) node.className=className;
    return node;
  }
  const empty = value => element('p',value,'empty');
  const note = value => element('p',value,'note');
  function row(...nodes) {
    const box=element('div',undefined,'row');
    box.append(...nodes);
    return box;
  }
  function facts(pairs) {
    const grid=element('dl',undefined,'facts');
    for (const [key,value] of pairs) {
      const cell=element('div');
      cell.append(element('dt',key),element('dd',value));
      grid.append(cell);
    }
    return grid;
  }
  function table(fields,rows) {
    const wrap=element('div',undefined,'scroll');
    const grid=element('table');
    const head=grid.createTHead().insertRow();
    fields.forEach(field=>head.append(element('th',field)));
    const tbody=grid.createTBody();
    for (const values of rows) {
      const tr=tbody.insertRow();
      values.forEach(value=>tr.append(element('td',value)));
    }
    wrap.append(grid);
    return wrap;
  }
  function notice(value='',error=false) {
    byId('notice').classList.toggle('error',error);
    byId('notice').textContent=value;
    byId('notice').hidden=!value;
  }

  // The bearer token is private to this closure and is never sent to a new
  // origin, a redirect, browser storage, the location bar or a log.
  let bearer='', actor=null, route='', records=[], selected=null, cursor=null;
  let epoch=0, selection=0, pending=null, saving=false, retry=null;
  const requests=new Set();
  const can = operation => actor?.permissions?.includes(operation)===true;
  function invalidate() {
    ++epoch;
    ++selection;
    for (const controller of requests) controller.abort();
    requests.clear();
  }
  function logout() {
    invalidate();
    bearer=''; actor=null; route=''; records=[]; selected=null; cursor=null;
    pending=null; retry=null; saving=false;
    if (dialog.open) dialog.close();
    for (const id of ['identity','cases','count','scope','detail','snapshot','engine-data','audit-data',
      'confirm-title','confirm-body']) byId(id).replaceChildren();
    for (const id of ['credential','player','search']) byId(id).value='';
    byId('filter').value='open';
    byId('logout').hidden=byId('console').hidden=true;
    byId('entry').hidden=false;
    byId('enter').disabled=byId('submit').disabled=byId('cancel').disabled=false;
    notice();
  }
  async function api(operation,query={},body) {
    const url=new URL('/v1/admin/ops/'+operation,location.origin);
    url.search=new URLSearchParams(query).toString();
    const controller=new AbortController();
    requests.add(controller);
    const timer=setTimeout(()=>controller.abort(),15000);
    try {
      const headers={Authorization:'Bearer '+bearer};
      if (body) headers['Content-Type']='application/json';
      const response=await fetch(url,{method:body ? 'POST' : 'GET',headers,signal:controller.signal,
        body:body ? JSON.stringify(body) : undefined,mode:'same-origin',redirect:'error',
        referrerPolicy:'no-referrer',cache:'no-store',credentials:'omit'});
      const data=await response.json().catch(()=>null);
      if (!response.ok || data?.ok!==true) {
        const failure=new Error();
        failure.status=response.status;
        failure.expired=response.status===401 || data?.error==='staff_unauthorized';
        throw failure;
      }
      return data;
    } finally {
      clearTimeout(timer);
      requests.delete(controller);
    }
  }
  function failed(error) {
    if (error.expired) logout();
    const message={400:'请求内容无效，请核对后重试。',403:'当前身份没有此项权限。',
      404:'未找到对应记录。',409:'工单已更新，请重新核对最新内容。',
      429:'请求过于频繁，请稍后刷新。',503:'服务暂不可用，请稍后重试。'};
    notice(error.expired ? '身份验证失败，请重新登录。' :
      message[error.status] ?? '未取得有效响应，请检查连接后刷新。',true);
  }

  function showContext(target,context) {
    target.replaceChildren();
    if (!context) {
      target.append(empty('暂无可用会话摘要。数据可能已过期或已删除。'));
      return;
    }
    const {quality,scoring,hardware,memory,play_input:play,play_analysis:analysis}=context;
    target.append(element('h3','最近会话摘要'),note('采样时间 '+time(context.sampled_at_ms)+
      '。请核对时间，当前摘要可能来自工单创建之后的会话。'));
    target.append(facts([['原规则分数',scoring?.score],['原规则建议',label(actionNames,scoring?.action)],
      ['采集完整度',label(statusNames,quality?.status)],['策略版本',scoring?.policy_version]]));
    if (quality?.missing?.length || quality?.inconsistent?.length)
      target.append(note('缺失项 '+list(quality.missing)+'　矛盾项 '+list(quality.inconsistent)));
    if (Array.isArray(scoring?.families) && scoring.families.length)
      target.append(table(['信号类别','最强分','类型编号','严重度'],
        scoring.families.slice(0,16).map(f=>[f.family,f.score,f.id,f.severity])));
    target.append(element('h3','游戏内动作'));
    if (play) {
      const model=context.range_lab;
      if (model) {
        const route={observe:'观察',retain_review:'保留复核',priority_check:'优先核验'};
        target.append(element('h3','靶场显示与命中关系 · LabV9'),
          facts([['观测时间',time(model.sampled_at_ms)],['模型状态',label(statusNames,model.status)],
            ['三个视图',model.status==='ready' ? (model.consensus?'一致':'分歧') : '—'],
            ['最低来源置信度',Number.isFinite(model.confidence)?model.confidence.toFixed(4):'—'],
            ['联合判定',label(route,model.judgment?.route)],
            ['与距离候选一致',model.candidate_conflict==null?'—':model.candidate_conflict?'否':'是']]),
          note('模型估计事件来源。置信度不能解释为玩家作弊概率。'));
      }
      const range=context.range;
      if (range) {
        target.append(element('h3','靶场表现 · 最近 '+text(range.windows)+' 批'),
          facts([['射击',range.shots],['命中',range.hits],['距靶心 ≤ 3',range.centers],
            ['快速移至靶心后命中',range.rapid_centers]]),
          note('来自靶场客户端的汇总。快速命中指单次移动至少 120 个逻辑单位后 80 毫秒内正中靶心。'));
      }
      target.append(facts([['本批时长（毫秒）',play.duration_ms],['移动帧数',play.moving_frames],
        ['鼠标按下标志',play.mouse_press_edges],['动作按下标志',play.action_press_edges]]));
      if (analysis) {
        const outputs=Array.isArray(analysis.reasons) ? analysis.reasons.map(code=>label(reasons,code)) : [];
        const state=analysis.review ? '建议人工复核　'+list(outputs) :
          analysis.status==='ready' ? '当前窗口未触发复核提示' : label(statusNames,analysis.status);
        target.append(element('p',state,analysis.review ? 'callout' : 'note'),
          note('连续完整批次 '+text(analysis.window_count)+' / '+text(analysis.required_windows)));
        const values=Object.entries(analysis.patterns ?? {}).slice(0,4);
        if (values.length) target.append(table(['观察模式','支持批次','规律性','周期（帧）'],
          values.map(([key,v])=>[label(reasons,key),v.support_windows,text(v.regularity_pct)+'%',v.period_frames])));
      }
      target.append(note('模型用合成游戏动作训练。规律性只描述采样模式。节奏玩法、辅助设备也可能触发提示，不能据此认定作弊。'));
    } else target.append(note('当前会话没有游戏内动作摘要。'));
    target.append(element('h3','会话环境'),facts([
      ['硬件短码变化',hardware?.changed===true ? '有变化' : hardware?.changed===false ? '无变化' : '不可比较'],
      ['内存采样',label(statusNames,quality?.memory_status)],['可用页数',memory?.available_pages],
      ['物理总页数',memory?.total_pages]]));
  }

  function requestId() {
    return Array.from(crypto.getRandomValues(new Uint8Array(16)),b=>b.toString(16).padStart(2,'0')).join('');
  }
  function decide(item,disposition) {
    if (saving || !can('resolve') || item!==selected || item.status!=='open') return;
    const dismiss=disposition==='dismissed';
    const reuse=retry && retry.case_id===item.case_id && retry.version===item.version &&
      retry.player_id===item.player_id && retry.disposition===disposition;
    pending=reuse ? retry : {player_id:item.player_id,case_id:item.case_id,version:item.version,
      disposition,reason_code:dismiss ? 'false_positive' : 'needs_review',request_id:requestId()};
    byId('confirm-title').textContent=dismiss ? '确认为误报并排除？' : '转交进一步复核？';
    byId('confirm-body').textContent='账号 '+text(item.player_id)+'　工单 '+text(item.case_id)+'　版本 '+text(item.version);
    dialog.showModal();
  }
  function renderDetail(item) {
    const host=byId('detail');
    const ticket=++selection;
    if (!item) { host.replaceChildren(empty('当前没有可查看的工单。')); return; }
    host.replaceChildren(row(element('h2',item.player_id),badge(item.status)),
      element('p','工单 '+text(item.case_id)+' · v'+text(item.version),'mono note'),
      facts([['来源',source(item.source)],['复核原因',label(reasons,item.reason_code)],
        ['累计次数',item.count],['创建时间',time(item.created_at_ms)],['最近更新',time(item.updated_at_ms)]]));
    if (item.status==='open' && can('resolve')) {
      const actions=element('div',undefined,'buttons');
      for (const [key,title] of [['dismissed','排除误报'],['escalated','转交复核']]) {
        const button=element('button',title,key==='escalated' ? 'primary' : '');
        button.type='button';
        button.addEventListener('click',()=>decide(item,key));
        actions.append(button);
      }
      host.append(actions);
    } else if (!can('resolve')) host.append(note('当前角色只能查看工单。'));
    if (can('context')) {
      const details=element('section');
      details.append(note('正在读取会话摘要…'));
      host.append(details);
      api('context',{player_id:item.player_id}).then(data=>{
        if (selection===ticket) showContext(details,data.context);
      }).catch(error=>{
        if (selection!==ticket) return;
        details.replaceChildren(note('暂时无法获取会话摘要。'));
        failed(error);
      });
    }
  }
  function badge(status) {
    return element('span',label(statuses,status),'badge '+(Object.hasOwn(statuses,status) ? status : ''));
  }
  const source = value => label({play:'游戏动作',play_input:'游戏动作',play_analysis:'游戏动作',
    range:'靶场命中',telemetry:'规则报告',relations:'关系核对',rules:'规则报告'},value);
  function renderList() {
    const term=byId('search').value.trim().toLowerCase(), filter=byId('filter').value;
    const rows=records.filter(r=>(filter==='all' || r.status===filter) &&
      [r.case_id,r.player_id,r.reason_code,label(reasons,r.reason_code)].some(v=>text(v).toLowerCase().includes(term)));
    const host=byId('cases');
    const current=rows.find(r=>r.case_id===selected?.case_id) ?? rows[0] ?? null;
    byId('count').textContent='显示 '+rows.length+' 条　已载入 '+records.length+' 条';
    host.replaceChildren();
    if (!rows.length) host.append(empty(records.length ? '当前筛选条件下没有工单。' : '暂无工单。'));
    function choose(item) {
      rows.forEach((record,i)=>host.children[i].setAttribute('aria-pressed',String(record===item)));
      if (selected!==item || !selected) {
        selected=item;
        renderDetail(item);
      }
    }
    for (const item of rows) {
      const button=element('button',undefined,'case');
      button.type='button';
      button.append(row(badge(item.status),element('span',time(item.updated_at_ms))),
        element('strong',item.player_id,'mono'),
        row(element('span',label(reasons,item.reason_code)),element('span',text(item.count)+' 次')));
      button.addEventListener('click',()=>choose(item));
      host.append(button);
    }
    choose(current);
  }

  async function load(view,before=null) {
    if (saving || !can(view)) return;
    invalidate();
    const ticket=epoch;
    route=view;
    notice();
    for (const button of nav) {
      const active=button.dataset.route===view;
      button.setAttribute('aria-current',active ? 'page' : 'false');
      byId(button.dataset.route).hidden=!active;
    }
    const target=byId({reviews:'detail',context:'snapshot',engine:'engine-data',audit:'audit-data'}[view]);
    target.replaceChildren(empty('正在读取…'));
    const account=byId('player').value;
    if (view==='context' && !account) { target.replaceChildren(empty('输入账号 ID 后查询最近一次会话。')); return; }
    if (view==='reviews') {
      selected=null; records=[];
      byId('cases').replaceChildren();
      byId('count').textContent='';
    }
    byId('older').hidden=true;
    const query=view==='context' ? {player_id:account} : view==='audit' ?
      {limit:25,...(before ? {before} : {})} : {};
    try {
      const data=await api(view,query);
      if (ticket!==epoch) return;
      if (view==='reviews') {
        records=data.reviews.slice(0,100);
        renderList();
      } else if (view==='context') {
        const details=element('section');
        target.replaceChildren(element('h2',account),details);
        showContext(details,data.context);
      } else if (view==='engine') {
        const e=data.engine;
        target.replaceChildren(row(element('h2','关系分析引擎'),element('span',label(statusNames,e.state),'badge')),
          facts([['模型',e.model],['启用状态',e.enabled ? '已启用' : '未启用'],['传播深度',e.depth],
            ['一致性阈值',e.threshold],['已预测',e.predictions],['已匹配',e.matched],['已归组',e.grouped],
            ['繁忙次数',e.busy],['失败次数',e.failures]]),
          note('总预测次数包含传统关系接口和靶场。下方分列靶场提交、完成推理和联合判定。'));
        if (e.range) target.append(element('h3','靶场关系观测'),
          facts([['新图',e.range.submitted],['完成推理',e.range.predictions],['联合判定',e.judgment?.evaluated],
            ['来源一致',e.judgment?.aligned],['待核实',e.judgment?.uncertain],['繁忙',e.range.busy],
            ['未启用',e.range.disabled],['推理失败',e.range.failures],['过期或撤回',e.range.discarded]]));
        if (e.automatic) target.append(element('h3','自动处置'),
          facts([['模式',label({active:'执行',shadow:'仅记录',off:'关闭'},e.automatic.mode)],
            ['复查请求',e.automatic.rechecks],['心跳核验',e.automatic.challenges],
            ['限时停权',e.automatic.suspensions],['仅记录',e.automatic.simulations],
            ['执行失败',e.automatic.failures],['自愿评估窗口',e.evaluation?.written]]));
      } else {
        const rows=data.events.slice(0,25);
        cursor=data.next_before;
        byId('older').hidden=rows.length<25 || !Number.isSafeInteger(cursor);
        target.replaceChildren(element('h2','操作记录'),note('本页共 '+rows.length+' 条，按记录顺序从新到旧排列。'));
        if (rows.length) target.append(table(['序号','本地时间','操作人','角色','操作','账号','结果','工单','结论'],
          rows.map(e=>[e.seq,time(e.at_ms),e.actor_id,label(roles,e.role),label(operations,e.operation),
            e.player_id,label(outcomes,e.outcome),e.case_id,label(statuses,e.disposition)])));
        else target.append(empty('没有更多记录。'));
      }
    } catch (error) {
      if (epoch!==ticket) return;
      target.replaceChildren(empty('读取失败，请刷新后重试。'));
      failed(error);
    }
  }

  byId('signin').addEventListener('submit',async event=>{
    event.preventDefault();
    if (byId('enter').disabled) return;
    const ticket=++epoch;
    byId('enter').disabled=true;
    bearer=byId('credential').value;
    byId('credential').value='';
    if (!/^[\x21-\x7e]{32,256}$/.test(bearer)) {
      logout();
      notice('令牌格式无效，请检查长度与空格。',true);
      return;
    }
    notice();
    try {
      const data=await api('me');
      if (ticket!==epoch) return;
      actor=data.actor;
      if (!Array.isArray(actor?.permissions)) throw new Error();
      for (const button of nav) button.hidden=!can(button.dataset.route);
      const first=nav.find(button=>!button.hidden);
      if (!first) { logout(); notice('当前角色没有工作台查看权限。',true); return; }
      byId('identity').textContent=text(actor.id)+' · '+label(roles,actor.role);
      byId('scope').textContent=(Array.isArray(actor.players) ? '授权账号 '+actor.players.length+' 个' :
        '全部授权账号')+'　最近 100 条 · 本地时间';
      byId('entry').hidden=true;
      byId('logout').hidden=byId('console').hidden=false;
      await load(first.dataset.route);
    } catch (error) {
      if (ticket===epoch) { logout(); failed(error); }
    }
  });
  byId('logout').addEventListener('click',()=>{ logout(); byId('credential').focus(); });
  window.addEventListener('pagehide',logout);
  nav.forEach(button=>button.addEventListener('click',()=>load(button.dataset.route)));
  byId('refresh').addEventListener('click',()=>load(route));
  byId('older').addEventListener('click',()=>load('audit',cursor));
  byId('search').addEventListener('input',renderList);
  byId('filter').addEventListener('change',renderList);
  byId('lookup').addEventListener('submit',event=>{ event.preventDefault(); load('context'); });
  byId('cancel').addEventListener('click',()=>dialog.close());
  dialog.addEventListener('cancel',event=>{ if (saving) event.preventDefault(); });
  dialog.addEventListener('close',()=>{ pending=null; });
  byId('submit').addEventListener('click',async()=>{
    if (!pending || saving || !can('resolve')) return;
    const ticket=epoch;
    const body=pending;
    retry=body;
    saving=byId('cancel').disabled=byId('submit').disabled=true;
    let error;
    try { await api('resolve',{},body); retry=null; }
    catch (failure) { error=failure; }
    if (ticket!==epoch) return;
    saving=byId('cancel').disabled=byId('submit').disabled=false;
    dialog.close();
    if (error?.expired) { failed(error); return; }
    const updated=epoch+1;
    await load('reviews');
    if (epoch!==updated || !byId('notice').hidden) return;
    if (error) {
      if (error.status) failed(error);
      else notice('提交结果暂不确定。请核对刷新后的工单状态，再决定是否重试。',true);
    } else notice(body.disposition==='dismissed' ? '已记录误报结论。' : '已转交进一步复核。');
  });
})();
