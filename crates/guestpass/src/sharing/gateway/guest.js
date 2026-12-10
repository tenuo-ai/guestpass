'use strict';
const $=id=>document.getElementById(id), show=(id,value=true)=>$(id).hidden=!value;
let ticket=location.hash.startsWith('#guestpass2:')?location.hash.slice(1):'', connection=new URLSearchParams(location.search).get('connection'), polling=false, refreshPending=false, catalog='', terminal=false;
const consentQuery=['/login','/consent'].includes(location.pathname)?location.search.slice(1):null;
const demo=location.pathname==='/demo', sendPage=location.pathname==='/send', passesPage=location.pathname==='/passes', askPage=location.pathname==='/ask', requestCode=location.pathname.startsWith('/r/')?location.pathname.slice(3):'';
let asked=askPage?new URLSearchParams(location.search).get('id')||'':'';
let oauthAsked='', oauthPollTimer=null, oauthPollActive=false, oauthPolling=false;
const isMacPlatform=()=>{const isTouchMac=navigator.platform==='MacIntel'&&(navigator.maxTouchPoints||0)>1;return /Mac/i.test(navigator.userAgentData?.platform||navigator.platform||'')&&!/iPhone|iPad|iPod/i.test(navigator.userAgent||'')&&!isTouchMac};
if(ticket)history.replaceState(null,'',location.pathname);
function sessionView(){show('landing',false);show('send-page',false);const helper=!!(ticket||connection||demo||consentQuery);show('session-intro',!helper);document.body.classList.toggle('helper',helper);document.title='Guestpass — Your guestpass';}
// The landing page names the gateway it is served from.
for(const n of document.querySelectorAll('.gateway-origin'))n.textContent=location.origin;
for(const a of document.querySelectorAll('header nav a')){if(a.origin===location.origin&&a.pathname===location.pathname&&!a.hash&&a.pathname!=='/')a.setAttribute('aria-current','page')}
function copyText(button,source,resetLabel){const label=resetLabel||button.textContent;return async()=>{const value=typeof source==='function'?source():source.value??source.textContent;try{await navigator.clipboard.writeText(value);button.textContent='Copied';setTimeout(()=>button.textContent=label,1500)}catch{if(source.select)source.select();else if(source.nodeType)getSelection().selectAllChildren(source)}}}
$('copy-demo').onclick=copyText($('copy-demo'),$('demo-command'),'Copy');
// Install switcher: npm, Homebrew, or signed macOS menu-bar app.
const installOptions={
  npm:{cmd:'npm install -g @tenuo/guestpass\nguestpass demo',note:'Runs a local sample session with a script playing the agent. Works on macOS and Linux with Claude Code, Cursor and any MCP client.'},
  brew:{cmd:'brew install tenuo-ai/tap/guestpass\nguestpass demo',note:'Installs the signed release binary on macOS and Linux. For the macOS menu-bar app, run: brew install --cask tenuo-ai/tap/guestpass-app'},
  macos:{cmd:null,note:'Or install the menu-bar app via Homebrew: brew install --cask tenuo-ai/tap/guestpass-app'}
};
const installTabs=[...document.querySelectorAll('.install-tab')];
function selectInstall(key){const opt=installOptions[key];if(!opt)return;for(const t of installTabs){const selected=t.dataset.install===key;t.setAttribute('aria-selected',String(selected));t.tabIndex=selected?0:-1}$('install-panel').setAttribute('aria-labelledby','install-tab-'+key);const isApp=opt.cmd===null;show('install-cli',!isApp);show('install-macos',isApp);if(!isApp)$('demo-command').textContent=opt.cmd;$('install-note').textContent=opt.note}
for(let i=0;i<installTabs.length;i++){const tab=installTabs[i];tab.onclick=()=>selectInstall(tab.dataset.install);tab.onkeydown=e=>{if(e.key==='ArrowRight'||e.key==='ArrowLeft'){e.preventDefault();const next=installTabs[(i+(e.key==='ArrowRight'?1:installTabs.length-1))%installTabs.length];selectInstall(next.dataset.install);next.focus()}}}
// The example pass card lets visitors switch between host machine types.
const passExamples={
  laptop:{title:"Give a container agent your laptop's tools.",story:"Run Claude Code or Cursor unattended in Docker or on a VPS. It uses the files, tests and local MCP tools you pick on your laptop, while your credentials stay there.",can:["Read package.json","Run npm test","Use gh / kubectl (with approval)"],cannot:["Read unlisted files via file tools","Run any other command","Copy your laptop's credentials"],from:"Your laptop",forWho:"Agent in Docker or VPS",valid:"30 min"},
  ci:{title:"Find out why the test fails on the runner.",story:"When the job fails, the runner stays up as a temporary MCP server for your local agent. Commands run offline, without the job's secrets.",can:["Read test-results/failure.json","Read package.json","Run npm test"],cannot:["Read unlisted files via file tools","Run any other command","Access runner secrets or edit hooks/CI"],from:"GitHub Actions runner",forWho:"Your local agent",valid:"15 min"},
  vm:{title:"Inspect a remote VM or container without SSH.",story:"Expose a running container, staging VM or headless server to your local agent. It reads the logs you allow and runs exact diagnostic commands, with no shell.",can:["Read /var/log/app/error.log","List /app/config","Run pg_isready --version"],cannot:["Open a shell or run arbitrary commands","Read unlisted files via file tools","Connect after the deadline"],from:"Container or remote VM",forWho:"Your local agent",valid:"15 min"}
};
const passTabs=[...document.querySelectorAll('.pass-tab')];
function selectPassExample(key){const ex=passExamples[key];if(!ex)return;for(const t of passTabs){const selected=t.dataset.example===key;t.setAttribute('aria-selected',String(selected));t.tabIndex=selected?0:-1}$('pass-panel').setAttribute('aria-labelledby','example-tab-'+key);$('pass-title').textContent=ex.title;$('pass-story').textContent=ex.story;$('pass-from').textContent=ex.from;$('pass-for').textContent=ex.forWho;$('pass-valid').textContent=ex.valid;const fill=(id,items)=>{const ul=$(id);if(!ul)return;ul.replaceChildren();for(const item of items){const li=document.createElement('li');li.textContent=item;ul.appendChild(li)}};fill('pass-can',ex.can);fill('pass-cannot',ex.cannot)}
for(let i=0;i<passTabs.length;i++){const tab=passTabs[i];tab.onclick=()=>selectPassExample(tab.dataset.example);tab.onkeydown=e=>{if(e.key==='ArrowRight'||e.key==='ArrowLeft'){e.preventDefault();const next=passTabs[(i+(e.key==='ArrowRight'?1:passTabs.length-1))%passTabs.length];selectPassExample(next.dataset.example);next.focus()}}}
// A recording plays unless the reader asked for less motion, and its button stops it: the still frame is what the page serves first.
for(const f of document.querySelectorAll('.demo-figure')){const i=f.querySelector('img'),b=f.querySelector('button');if(!i||!b)continue;let on=false;const set=v=>{on=v;i.src=v?i.dataset.gif:i.dataset.still;b.textContent=v?'Pause the recording':'Play the recording'};b.onclick=()=>set(!on);b.hidden=false;if(!matchMedia('(prefers-reduced-motion: reduce)').matches)set(true)}
for(const b of document.querySelectorAll('.copy-pre')){const pre=b.parentElement&&b.parentElement.querySelector('pre');if(pre)b.onclick=copyText(b,pre,'Copy')}
if(ticket||connection||consentQuery||demo||passesPage||askPage||requestCode)sessionView();if(askPage||requestCode){$('session-intro').querySelector('h1').textContent=askPage?'Ask for a guestpass.':'You were asked for a guestpass.';$('session-intro').querySelector('.lede').textContent=askPage?'Debug on someone else\u2019s machine with your own AI agent. They choose what you can read and run.':'Someone wants to help with a problem on your machine.';document.title=askPage?'Guestpass \u2014 Ask for a guestpass':'Guestpass \u2014 A request for a guestpass';}if(passesPage){$('session-intro').querySelector('h1').textContent='Your guestpasses.';$('session-intro').querySelector('.lede').textContent='The guestpasses you accepted in this browser.';document.title='Guestpass — Your guestpasses';}else if(sendPage){show('landing',false);show('send-page');document.title='Guestpass — Send a guestpass';}
function node(parent,tag,text){const n=document.createElement(tag);if(text!==undefined)n.textContent=text;parent.append(n);return n}
async function api(path,data){const response=await fetch(path,{method:data?'POST':'GET',headers:data?{'Content-Type':'application/json'}:{},body:data?JSON.stringify(data):undefined,credentials:'same-origin'});const value=await response.json();if(!response.ok){const error=Error(value.error_description||'This connection is unavailable. Check with the owner or reopen your invitation in this browser.');error.code=value.error;throw error;}return value}
function problem(error){
if(['access_revoked','access_expired','session_ended'].includes(error.code)){
terminal=true;for(const id of ['claim','demo-claim','waiting','ready','tools','consent','connect-first','empty'])show(id,false);
$('message').textContent='';$('ended-title').textContent=error.code==='access_revoked'?'The owner revoked access':error.code==='access_expired'?'Your access window has ended':'The sharing session has ended';
$('ended-description').textContent=error.message;show('ended');document.title='Access ended — Guestpass';
}else $('message').textContent=error.message;
}
async function refresh(){if(!connection||terminal)return;if(polling){refreshPending=true;return}polling=true;try{const s=await api('/guest/state?id='+encodeURIComponent(connection));if(terminal)return;$('message').textContent='';show('claim',false);show('waiting',s.pending);show('ready',!s.pending);show('tools',!s.pending);$('holder').textContent=s.holder;if(!s.pending){$('session-name').textContent=s.name?'Approved for '+s.name+'.':'';$('url').value=s.url;$('claude-cmd').textContent='claude mcp add --transport http guestpass '+s.url;$('config').textContent=JSON.stringify({mcpServers:{guestpass:{url:s.url}}},null,2);$('expiry').textContent='Ends '+new Date(s.expires*1000).toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit',timeZoneName:'short'});const next=JSON.stringify(s.tools);if(next!==catalog){renderTools(s.tools);catalog=next}}}catch(e){problem(e);show('waiting',false);show('ready',false);show('tools',false)}finally{polling=false;if(refreshPending&&!terminal){refreshPending=false;refresh()}}}
$('accept').onclick=async()=>{const b=$('accept');b.disabled=true;try{const r=await api('/guest/claim',{ticket});connection=r.id;ticket='';history.replaceState(null,'','/?connection='+encodeURIComponent(connection));await refresh()}catch(e){problem(e)}finally{b.disabled=false}};
$('demo-open').onclick=async()=>{const b=$('demo-open');b.disabled=true;$('tools').open=true;try{const r=await api('/guest/demo',{});connection=r.id;history.replaceState(null,'','/?connection='+encodeURIComponent(connection));show('demo-claim',false);await refresh()}catch(e){problem(e)}finally{b.disabled=false}};
// The example pass on the landing page is a live one where this gateway
// offers a demo: its code leads to /demo.
async function livePass(){try{const d=await api('/guest/demo'),items=[...(d.files||[]).map(f=>'Read '+f),...(d.commands||[]).map(c=>'Run '+c)];if(!d.available)return;show('hero-try');if(!items.length)return;const runs=(d.commands||[]).length>0;$('demo-sample-items').textContent='Offers: '+items.join(', ')+'.';$('demo-sample-scope').textContent=runs?'File tools read only listed paths. Shared commands run offline in a sandbox, can read non-secret project files, can change them outside hooks, workflows and agent config, and cannot read demo credentials.':'File tools read only listed paths. No commands or credentials are shared.';if(d.qr){const c=$('pass-qr'),q=d.qr,quiet=4,cell=Math.max(1,Math.floor(c.width/(q.size+2*quiet))),pad=Math.floor((c.width-cell*q.size)/2),g=c.getContext('2d');g.fillStyle='#f9f7f0';g.fillRect(0,0,c.width,c.height);g.fillStyle='#192b43';for(let y=0;y<q.size;y++)for(let x=0;x<q.size;x++)if(q.modules[y*q.size+x]==='1')g.fillRect(pad+x*cell,pad+y*cell,cell,cell);show('demo-sample-qr');}show('pass-live');}catch{/* No demo here: the CI card stays as shown. */}}
$('copy').onclick=async()=>{try{await navigator.clipboard.writeText($('url').value);$('copy').textContent='Copied';setTimeout(()=>$('copy').textContent='Copy URL',1500)}catch{$('url').select();$('message').textContent='Copy the selected URL.'}};
$('copy-claude').onclick=copyText($('copy-claude'),$('claude-cmd'),'Copy');
$('copy-config').onclick=copyText($('copy-config'),$('config'),'Copy JSON');
$('copy-holder').onclick=copyText($('copy-holder'),$('holder'),'Copy key');
$('copy-request').onclick=copyText($('copy-request'),$('request-command'),'Copy');
$('copy-oauth-request').onclick=copyText($('copy-oauth-request'),$('oauth-request-command'),'Copy');
function stopOauthPoll(){oauthPollActive=false;if(oauthPollTimer){clearTimeout(oauthPollTimer);oauthPollTimer=null}}
function scheduleOauthPoll(){if(!oauthPollActive||oauthPollTimer)return;oauthPollTimer=setTimeout(runOauthPoll,2000)}
async function runOauthPoll(){
  oauthPollTimer=null;
  if(!oauthPollActive||oauthPolling)return;
  oauthPolling=true;
  try{
    if(oauthAsked){
      try{
        const d=await api('/guest/request?id='+encodeURIComponent(oauthAsked));
        if(!oauthPollActive)return;
        if(d.connection){stopOauthPoll();show('connect-first',false);await initialize();return}
      }catch(e){
        if(!oauthPollActive)return;
        if(e&&e.code==='request_unavailable'){
          oauthAsked='';
          show('oauth-request-ready',false);
          $('oauth-connect-machine').disabled=false;
          $('message').textContent='That request expired. Click Connect my machine to create a new one.';
        }
      }
    }
    try{
      const list=await api('/guest/connections');
      if(!oauthPollActive)return;
      for(const id of list.connections){
        try{
          const st=await api('/guest/state?id='+encodeURIComponent(id));
          if(!oauthPollActive)return;
          if(!st.pending){stopOauthPoll();show('connect-first',false);await initialize();return}
        }catch{/* Skip expired or revoked connections. */}
      }
    }catch{/* Keep waiting until approved or user cancels. */}
  }finally{
    oauthPolling=false;
    if(oauthPollActive)scheduleOauthPoll();
  }
}
async function showConnectFirst(){
  show('empty',false);show('connect-first');
  try{const d=await api('/guest/demo');const hasDemo=Boolean(d.available);show('oauth-demo',hasDemo);show('oauth-demo-hint',hasDemo)}catch{show('oauth-demo',false);show('oauth-demo-hint',false)}
  if(!oauthPollActive){oauthPollActive=true;scheduleOauthPoll()}
}
$('oauth-connect-machine').onclick=async()=>{
  const b=$('oauth-connect-machine');b.disabled=true;
  try{
    const r=await api('/guest/request',{name:'Remote MCP client'});
    oauthAsked=r.id;
    $('oauth-request-command').textContent='npx @tenuo/guestpass expose . \\\n  --for '+r.link+' --open';
    $('oauth-mac-app').href='guestpass://answer?link='+encodeURIComponent(r.link);
    show('oauth-mac-app-row',isMacPlatform());
    show('oauth-request-ready');
    $('message').textContent='';
  }catch(e){problem(e);b.disabled=false}
};
$('oauth-demo').onclick=async()=>{
  const b=$('oauth-demo');b.disabled=true;
  try{
    await api('/guest/demo',{});
    stopOauthPoll();
    show('connect-first',false);
    await initialize();
  }catch(e){problem(e);b.disabled=false}
};
$('approve').onclick=async()=>{const b=$('approve');b.disabled=true;try{const r=await api('/oauth/approve',{query:consentQuery,connection});location.assign(r.redirect)}catch(e){problem(e);b.disabled=false}};
$('deny').onclick=async()=>{try{const r=await api('/oauth/deny',{query:consentQuery,connection});location.assign(r.redirect)}catch(e){problem(e)}};
const toolNodes=new Map();
function formatToolResult(res){
  const raw=JSON.stringify(res,null,2);
  if(!res||typeof res!=='object')return {meta:'',text:String(res??''),isError:false,nextOffset:null,raw};
  if(res.isError){
    const text=Array.isArray(res.content)?res.content.map(c=>c.text??JSON.stringify(c)).join('\n'):raw;
    return {meta:'Tool error',text,isError:true,nextOffset:null,raw};
  }
  if(Array.isArray(res.content)&&res.content.length){
    if(res.content.length===1&&res.content[0]&&typeof res.content[0].text==='string'){
      try{
        const p=JSON.parse(res.content[0].text);
        if(p&&typeof p==='object'&&!Array.isArray(p)){
          if(p.kind==='read'&&typeof p.text==='string'){
            const parts=[];
            if(typeof p.line==='number'&&typeof p.lines==='number')parts.push('line '+p.line+' of '+p.lines);
            if(typeof p.size==='number')parts.push(p.size+' bytes');
            if(p.redactions)parts.push(p.redactions+' redacted');
            if(p.truncated)parts.push(p.next_offset!=null?'truncated · next_offset '+p.next_offset:'truncated');
            return {meta:parts.join(' · '),text:p.text||'(empty)',isError:false,nextOffset:p.truncated&&p.next_offset!=null?p.next_offset:null,raw};
          }
          if(p.kind==='run'){
            const parts=[];
            if(p.stopped)parts.push('stopped: '+p.stopped);
            else if(p.exit_code!=null)parts.push('exit '+p.exit_code);
            if(p.isolation)parts.push(p.isolation);
            if(p.redactions)parts.push(p.redactions+' redacted');
            let text=p.stdout||'';
            if(p.stderr)text+=(text&&!text.endsWith('\n')?'\n':'')+'--- stderr ---\n'+p.stderr;
            return {meta:parts.join(' · '),text:text||'(no output)',isError:Boolean(p.stopped)||p.exit_code!==0,nextOffset:null,raw};
          }
          if(typeof p.logs==='string'){
            const parts=[];
            if(p.namespace||p.pod)parts.push([p.namespace,p.pod].filter(Boolean).join(' / '));
            if(p.bounded)parts.push('bounded');
            return {meta:parts.join(' · '),text:p.logs||'(no log lines)',isError:false,nextOffset:null,raw};
          }
        }
        return {meta:'',text:JSON.stringify(p,null,2),isError:false,nextOffset:null,raw};
      }catch{/* Not JSON: show text content directly. */}
    }
    return {meta:'',text:res.content.map(c=>c&&typeof c.text==='string'?c.text:JSON.stringify(c)).join('\n\n'),isError:false,nextOffset:null,raw};
  }
  return {meta:'',text:raw,isError:false,nextOffset:null,raw};
}
function buildToolCard(tool){
  const box=document.createElement('div');box.className='tool';
  node(box,'h3',tool.title||tool.name);
  node(box,'p',tool.description||'');
  const detail=node(box,'details');node(detail,'summary','Review arguments and run');
  const schema=tool.inputSchema.allOf?.[0]||tool.inputSchema, fixed=tool.inputSchema.allOf?.[1]?.properties||{}, fields=[];
  for(const [name,property] of Object.entries(schema.properties||{})){
    node(detail,'label',name+(schema.required?.includes(name)?' *':''));
    let input;
    if(property.enum){input=node(detail,'select');for(const choice of property.enum){const option=node(input,'option',String(choice));option.value=JSON.stringify(choice)}}
    else{input=node(detail,property.type==='object'||property.type==='array'?'textarea':'input');input.type=property.type==='boolean'?'checkbox':property.type==='number'||property.type==='integer'?'number':'text';if(input.type==='number'&&property.type==='number')input.step='any'}
    input.setAttribute('aria-label',name);
    if(property.description){input.title=property.description;const help=node(detail,'span',property.description);help.className='field-help';}
    const pin=fixed[name]||(property&&typeof property==='object'&&'const'in property?property:null);
    if(pin&&'const'in pin){input.disabled=true;if(input.type==='checkbox')input.checked=pin.const===true;else if(input.tagName==='SELECT')input.value=JSON.stringify(pin.const);else input.value=typeof pin.const==='string'?pin.const:JSON.stringify(pin.const)}
    else if(property&&typeof property==='object'&&property.default!==undefined){if(input.type==='checkbox')input.checked=property.default===true;else if(input.tagName==='SELECT')input.value=JSON.stringify(property.default);else input.value=typeof property.default==='object'?JSON.stringify(property.default):String(property.default)}
    fields.push({name,property,input,fixed:pin});
  }
  const advanced=node(detail,'details');node(advanced,'summary','JSON arguments (optional override)');
  const raw=node(advanced,'textarea');raw.placeholder='Leave blank to use the fields above';raw.setAttribute('aria-label','JSON arguments for '+tool.name);
  const button=node(detail,'button','Run tool');
  const resultWrap=node(detail,'div');resultWrap.className='tool-result';resultWrap.hidden=true;
  const bar=node(resultWrap,'div');bar.className='tool-result-bar';
  const meta=node(bar,'span');meta.className='tool-result-meta';
  const actions=node(bar,'div');actions.className='tool-result-actions';
  const nextBtn=node(actions,'button','Read next part');nextBtn.className='secondary';nextBtn.hidden=true;
  const rawBtn=node(actions,'button','Raw JSON');rawBtn.className='secondary';rawBtn.hidden=true;
  const output=node(resultWrap,'pre');
  let showingRaw=false, lastFormatted=null;
  rawBtn.onclick=()=>{if(!lastFormatted)return;showingRaw=!showingRaw;output.textContent=showingRaw?lastFormatted.raw:lastFormatted.text;rawBtn.textContent=showingRaw?'Formatted':'Raw JSON'};
  button.onclick=async()=>{
    button.disabled=true;resultWrap.hidden=false;resultWrap.classList.remove('is-error');
    meta.textContent='Running…';nextBtn.hidden=true;rawBtn.hidden=true;output.textContent='';
    try{
      let args={};
      if(raw.value.trim())args=JSON.parse(raw.value);
      else for(const {name,property,input,fixed}of fields){
        if(fixed&&'const'in fixed){args[name]=fixed.const;continue}
        if(property.enum){args[name]=JSON.parse(input.value);continue}
        if(input.type==='checkbox'){args[name]=input.checked;continue}
        if(input.value===''&&!schema.required?.includes(name))continue;
        args[name]=['object','array','number','integer'].includes(property.type)?JSON.parse(input.value):input.value;
      }
      const r=await api('/guest/call',{id:connection,name:tool.name,arguments:args});
      const formatted=formatToolResult(r.result||r.error);
      lastFormatted=formatted;showingRaw=false;
      meta.textContent=formatted.meta;output.textContent=formatted.text;
      resultWrap.classList.toggle('is-error',formatted.isError);
      rawBtn.hidden=false;rawBtn.textContent='Raw JSON';
      const offsetField=fields.find(f=>f.name==='offset');
      if(formatted.nextOffset!=null&&offsetField&&!raw.value.trim()){
        nextBtn.hidden=false;
        nextBtn.onclick=()=>{offsetField.input.value=String(formatted.nextOffset);button.click()};
      }
    }catch(e){
      if(['access_revoked','access_expired','session_ended'].includes(e.code)){problem(e);return}
      if(e.code==='invalid_request'){await refresh();if(terminal)return}
      lastFormatted=null;meta.textContent='Error';output.textContent=e.message;
      resultWrap.classList.add('is-error');
    }finally{button.disabled=false}
  };
  return box;
}
function renderTools(tools){
  const kept=new Set(), ordered=[];
  for(const tool of tools){
    const key=JSON.stringify(tool), existing=toolNodes.get(tool.name);
    if(existing&&existing.key===key){ordered.push(existing.el);kept.add(tool.name);continue}
    const el=buildToolCard(tool);
    toolNodes.set(tool.name,{key,el});ordered.push(el);kept.add(tool.name);
  }
  for(const name of [...toolNodes.keys()])if(!kept.has(name))toolNodes.delete(name);
  $('tool-list').replaceChildren(...ordered);
}
const when=t=>new Date(t*1000).toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'});
// Asking for a guestpass: a link to send, then this page becomes the guestpass.
function askMade(d){show('ask-form',false);show('ask-made');$('ask-link').value=d.link;$('ask-expiry').textContent='The link works once, until '+when(d.expires)+'.';$('ask-status').textContent='Waiting for them to approve. Keep this page open, or come back to it in this browser.'}
async function askPoll(){if(!askPage||!asked)return;try{const d=await api('/guest/request?id='+encodeURIComponent(asked));if(d.connection)location.assign('/?connection='+encodeURIComponent(d.connection))}catch(e){$('ask-status').textContent=e.message}}
async function askView(){show('empty',false);show('ask-view');if(!asked)return;const d=await api('/guest/request?id='+encodeURIComponent(asked));if(!d.mine){asked='';history.replaceState(null,'','/ask');$('message').textContent='That request was made in another browser. Create a new one here.';return}if(d.connection){location.assign('/?connection='+encodeURIComponent(d.connection));return}askMade(d)}
$('ask-create').onclick=async()=>{const b=$('ask-create');b.disabled=true;try{const r=await api('/guest/request',{name:$('ask-name').value});asked=r.id;history.replaceState(null,'','/ask?id='+encodeURIComponent(asked));$('message').textContent='';askMade(r)}catch(e){$('message').textContent=e.message}finally{b.disabled=false}};
$('ask-copy').onclick=async()=>{try{await navigator.clipboard.writeText($('ask-link').value);$('ask-copy').textContent='Copied';setTimeout(()=>$('ask-copy').textContent='Copy link',1500)}catch{$('ask-link').select()}};
// The page a request's link opens, for the person asked.
async function requestShow(){try{const d=await api('/guest/request?id='+encodeURIComponent(requestCode));$('request-title').textContent=d.name+' asked for a guestpass';$('request-who').textContent='The name is what they typed; it is not verified. Continue only if you asked this person for help.';if(d.granted){show('request-open',false);$('request-who').textContent='This request was approved. A link works once.';return}show('request-open');$('request-command').textContent='npx @tenuo/guestpass expose . \\\n  --for '+d.link+' --open';$('open-mac-app').href='guestpass://answer?link='+encodeURIComponent(d.link);show('open-mac-app-row',isMacPlatform());$('request-presence').textContent=d.waiting?'Their page is open now: they will see your approval at once.':'Their page is not open right now. They see your approval when they come back, if the guestpass has not ended by then.'}catch(e){show('request-open',false);$('request-title').textContent='This request is not available';$('request-who').textContent=e.message}}
async function requestView(){show('empty',false);show('request-view');await requestShow()}
async function initialize(){try{if(consentQuery){show('empty',false);show('connect-first',false);const list=await api('/guest/connections');
if(!list.connections.length){if(location.pathname==='/login'){await showConnectFirst();return}throw Error('Open your invitation in this browser and wait for owner approval first.');}
const select=document.createElement('select');select.setAttribute('aria-label','Shared connection');let pending=false;
for(const id of list.connections){try{const state=await api('/guest/state?id='+encodeURIComponent(id));if(state.pending){pending=true;continue;}const count=(state.tools||[]).length, label=(state.name||id)+' · '+count+' tool'+(count===1?'':'s')+(state.expires?' · ends '+when(state.expires):'');const option=node(select,'option',label);option.value=id}catch{/* Expired or revoked connections are not selectable. */}}
if(!select.options.length){if(pending){$('message').textContent='Waiting for owner approval. This page will continue automatically; keep your invitation page open to compare the connection key.';setTimeout(initialize,2000);return;}if(location.pathname==='/login'){await showConnectFirst();return}throw Error('No active connections. Ask the owner for a new invitation and open it in this browser.');}
stopOauthPoll();
const oldSelect=$('consent').querySelector('select');if(oldSelect)oldSelect.remove();
$('message').textContent='';$('consent').insertBefore(select,$('approve').parentElement);
connection=select.value;
let previewVersion=0;
async function preview(){const version=++previewVersion;$('approve').disabled=true;const r=await api('/guest/authorize',{query:consentQuery,connection});if(version!==previewVersion)return;
const login=r.kind==='login',d=r.destination||{},where=d.kind==='local'?'an app on this computer':d.kind==='site'?'the website '+d.host:d.kind==='other'?'an app at '+d.host:'this app';$('client').textContent=login?'Choose a connection for '+where:'Allow '+where+' to use these tools?';$('client-claim').textContent='It calls itself \u201c'+r.client+'\u201d. That name is its own and is not checked.'+(d.kind==='site'||d.kind==='other'?' Access is sent to '+d.host+': continue only if you started this from there.':'');
$('consent-explanation').textContent=login?'Choose an owner-approved connection. You will review client access on the next screen.':'This client will be able to use the tools in this connection until the owner revokes access or the grant expires. The bridge signs calls on your behalf.';
$('consent-expiry').textContent='Access ends '+new Date(r.expires*1000).toLocaleString();$('consent-tools').replaceChildren();for(const tool of r.tools||[])node($('consent-tools'),'li',(tool.title||tool.name)+(tool.description?' — '+tool.description:''));
$('approve').textContent=login?'Continue':'Allow connection';$('resource').textContent='Shared connection: '+r.name+' · Client callbacks: '+JSON.stringify(r.redirect);select.hidden=!login;$('approve').disabled=false}

select.onchange=()=>{connection=select.value;preview().catch(problem)};
await preview();show('consent')}else if(askPage){await askView()}else if(requestCode){await requestView()}else if(demo){show('demo-claim')}else if(ticket){show('claim');$('invitation').textContent='Whoever runs this bridge can see the tool results that pass through it, and holds the key that signs your calls from this browser; it can use that key only within the guestpass. The owner will see this bridge as the custodian of your signing key. Compare the connection key after requesting access.'}else if(connection)await refresh();else {try{const list=await api('/guest/connections');for(const id of list.connections){try{const s=await api('/guest/state?id='+encodeURIComponent(id));const link=node($('connection-list'),'a',(s.name||'Pending connection')+(s.pending?' · waiting for approval':' · ends '+new Date(s.expires*1000).toLocaleString(undefined,{month:'short',day:'numeric',hour:'numeric',minute:'2-digit'})));link.href='/?connection='+encodeURIComponent(id);node($('connection-list'),'br');if(passesPage)show('connections');show('nav-held');}catch{/* Unavailable connections are omitted. */}}}catch{/* A new browser has no connections yet. */}if(passesPage&&!$('connection-list').children.length)show('empty')}}catch(e){problem(e);if(!terminal)show('empty')}}
initialize();
if(!consentQuery)setInterval(refresh,2000);
if(askPage)setInterval(askPoll,3000);if(requestCode)setInterval(requestShow,10000);

// An invitation can be opened while the landing page is already loaded.
window.addEventListener('hashchange',()=>{
  const incoming=location.hash.slice(1);
  if(!incoming.startsWith('guestpass2:')){
    if(ticket)location.reload();
    return;
  }
  ticket=incoming;connection=null;catalog='';toolNodes.clear();terminal=false;sessionView();
  history.replaceState(null,'',location.pathname);
  for(const id of ['empty','demo-claim','waiting','ready','tools','consent','connections','ended'])show(id,false);
  $('message').textContent='';show('claim');
});
if(!ticket&&!connection&&!consentQuery&&!demo)livePass();
