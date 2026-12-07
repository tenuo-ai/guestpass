'use strict';
for(const a of document.querySelectorAll('header nav a')){
  // This script also runs on the page for an address that does not exist.
  if(a.getAttribute('href')==='/guides'&&/^\/guides(\/|$)/.test(location.pathname))a.setAttribute('aria-current','page');
}
for(const pre of document.querySelectorAll('.guide pre')){
  const wrap=document.createElement('div');
  wrap.className='code-wrap';
  pre.parentNode.insertBefore(wrap,pre);
  wrap.append(pre);
  const btn=document.createElement('button');
  btn.type='button';
  btn.className='secondary code-copy';
  btn.textContent='Copy';
  btn.onclick=async()=>{
    try{
      await navigator.clipboard.writeText(pre.textContent);
      btn.textContent='Copied';
      setTimeout(()=>btn.textContent='Copy',1500);
    }catch{
      getSelection().selectAllChildren(pre);
    }
  };
  wrap.append(btn);
}
fetch('/guest/connections',{credentials:'same-origin'})
  .then(r=>r.ok?r.json():null)
  .then(d=>{if(d&&Array.isArray(d.connections)&&d.connections.length){const nav=document.getElementById('nav-held');if(nav)nav.hidden=false}})
  .catch(()=>{});

