// Use only the throwaway service started by run.py. No real credentials or submitted data.
const assert = require('node:assert/strict');
const fs = require('node:fs/promises');
const { chromium } = require('playwright');
const url = process.argv[2];
assert.match(url, /^http:\/\/127\.0\.0\.1:\d+$/);
const key = 'browser-fixture';
const headers = { Authorization: 'Bearer '+key };
const errors = [];

async function scenario(browser) {
  async function login(page, wrongKey=false) {
    page.setDefaultTimeout(12000);
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(url);
    await page.locator('#key').waitFor();
    if (wrongKey) {
      await page.fill('#key', 'wrong');
      await Promise.all([page.waitForResponse(r=>r.status()===401),page.click('#unlock button')]);
      await page.waitForSelector('#unlock');
      assert.equal(await page.isVisible('#content'),false);
    }
    await page.fill('#key',key);
    await page.click('#unlock button');
    await page.waitForSelector('#rows tbody', {timeout:95000});
    assert.equal(await page.evaluate(()=>JSON.stringify([localStorage,sessionStorage]).includes('browser-fixture')),false);
  }
  const page = await browser.newPage({viewport:{width:1440,height:900}});
  const visible = text => page.getByText(text,{exact:true}).first().waitFor();
  const click = selector => page.locator(selector).first().click();
  const close = async()=>{await page.keyboard.press('Escape');await page.locator('dialog').waitFor({state:'hidden'});};
  const checkWidth = async()=>assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),true);
  const first = '#rows tbody button';
  const openCase = async p => {
    await p.locator(first).first().click();
    await p.waitForSelector('#decision');
  };
  async function save(p,status,note){
    await p.selectOption('#status',status);
    await p.fill('#note',note);
    await p.click('#decision');
  }
  await login(page,true);
  assert.deepEqual(await page.locator('#stats strong').allTextContents(),['500','66,360','83','17']);
  assert.deepEqual(await page.locator('.linekey b').allTextContents(),['46','29','8']);
  await page.selectOption('#range','7');
  await page.locator('#volume svg').focus();
  await page.keyboard.press('ArrowLeft');
  await page.waitForSelector('#hover');
  assert.match(await page.innerText('#hover'),/events/);
  await click('[data-do="help"]');
  await click('#modal [data-do="guide"]');
  await visible('How risk is assessed');
  await close();
  console.log('PASS protected access, totals, chart controls, keyboard and model guide');

  const other=await browser.newPage();
  await login(other);
  await openCase(other);
  await openCase(page);
  await visible('API abuse');
  assert.match(await page.innerText('.evidence'),/27 requests/);
  await page.locator('details summary').click();
  assert.match(await page.innerText('.trace'),/Isolation Forest increased/);
  assert.match(await page.innerText('.trace'),/Priority without Forest/);
  assert.match(await page.innerText('.trace'),/leave the review decision unchanged/);
  assert.match(await page.innerText('.trace'),/1\.400/);
  await page.locator('details summary').click();
  await click('[data-tab="1"]');
  await page.waitForSelector('#timeline article');
  await click('[data-do="timenext"]');
  await page.waitForSelector('#timeline [data-do="timeprev"]:enabled');
  await click('[data-tab="0"]');
  await save(page,'investigating','   ');
  await visible('Enter a note before saving.');
  await save(page,'investigating','Confirming client activity <test>');
  await visible('Investigating');
  await save(other,'resolved','Stale second tab');
  await other.waitForSelector('#dialog-error');
  assert.match(await other.innerText('#dialog-error'),/Case changed/);
  assert(await other.isDisabled('#decision'));
  await other.keyboard.press('Escape');
  await openCase(page);
  await click('[data-tab="2"]');
  await visible('Confirming client activity <test>');
  await click('[data-tab="0"]');
  await save(page,'legitimate','Checked');
  await page.waitForFunction(()=>document.querySelector('#case-count').textContent==='16');
  await click('#view-all');
  await page.selectOption('[data-filter=status]','legitimate');
  await visible('1 result');
  await openCase(page);
  await click('[data-do=account]');
  await page.waitForSelector('#timeline article');
  await click('[data-do=related]');
  await page.waitForSelector('#decision');
  await close();
  await page.selectOption('[data-filter=status]','');
  await page.selectOption('[data-filter=pattern]','account_takeover');
  await visible('8 results');
  await page.selectOption('[data-filter=newest]','true');
  await page.waitForSelector('#rows:not([aria-busy])');
  assert.match(await page.locator('#rows tbody tr').first().innerText(),/23 Jan 2026/);
  const download=page.waitForEvent('download');
  await click('#export');
  const csv=await fs.readFile(await (await download).path(),'utf8');
  assert.equal(csv.split('\r\n').length,9);
  assert.doesNotMatch(csv,/scenario|is_attack|attack_type|api abuse/i);
  console.log('PASS investigation, history, closure, stale revision rejection, filters and CSV');

  await click('nav [data-view=accounts]');
  await visible('500 results');
  await click('[data-do=next]');
  await visible('21–40 of 500');
  await click('[data-do=prev]');
  await page.fill('#search','no-such-id');
  await visible('No matches');
  await click('[data-do=clear]');
  await visible('500 results');
  await page.fill('#search','sim-42-000464');
  await visible('1 result');
  await click(first);
  await page.waitForSelector('#timeline article');
  await close();
  await click('nav [data-view=events]');
  await visible('66,360 results');
  await page.selectOption('[data-filter=alerts]','true');
  await visible('83 results');
  await page.fill('#search','SIM-42-000401');
  await page.getByRole('button',{name:'SIM-42-000401',exact:true}).first().waitFor();
  await page.locator('#rows tbody tr').filter({has:page.locator('[title="Priority 55.62 of 100"]')})
    .getByRole('button',{name:'SIM-42-000401',exact:true}).click();
  await page.locator('details summary').click();
  assert.match(await page.innerText('.trace'),/44\.64/);
  assert.match(await page.innerText('.trace'),/remove this event from review/);
  await close();
  await page.fill('#search','');
  await visible('83 results');
  await click(first);
  await click('[data-do=related]');
  await page.waitForSelector('#decision');
  await close();
  for(const width of [320,390,768,1024,1280]){
    await page.setViewportSize({width,height:800});
    await checkWidth();
  }
  await page.setViewportSize({width:390,height:810});
  await click('#menu');
  await click('nav [data-view=overview]');
  await visible('66,360');
  await checkWidth();
  await openCase(page);
  assert.equal(await page.locator('dialog').evaluate(d=>d.scrollWidth<=d.clientWidth),true);
  await close();
  console.log('PASS account and event navigation, pagination, search, empty filters and mobile drawer');

  await other.reload();
  await login(other);
  await openCase(other);
  await click('#run');
  await page.selectOption('#preset','development');
  await click('#simulation .primary');
  await visible('6,954');
  await save(other,'escalated','Old demo');
  await other.waitForSelector('#dialog-error');
  assert.match(await other.innerText('#dialog-error'),/Demo replaced/);
  await other.close();
  await click('#run');
  await page.selectOption('#preset','stress');
  await click('#simulation .primary');
  await page.getByText('66,768',{exact:true}).waitFor({timeout:60000});
  await visible('550');
  await page.setViewportSize({width:1440,height:900});
  await click('#run');
  await page.selectOption('#preset','broker');
  await click('#simulation .primary');
  await page.getByText('58,797',{exact:true}).waitFor({timeout:60000});
  await click('nav [data-view=events]');
  await visible('58,797 results');
  await click(first);
  await visible('Broker observations');
  await visible('Access path');
  assert.doesNotMatch(await page.innerText('dialog'),/case_id|is_attack|attack_type|scenario|available_at/);
  await close();
  console.log('PASS broker activity replay and event observations');
  await click('#run');
  await page.selectOption('#preset','orders');
  await click('#simulation .primary');
  await visible('5 results');
  await page.getByText(/2 orders with disputes/).waitFor();
  const orderRow = i => page.locator('#rows tbody tr').filter({hasText:'ticket-'+i});
  for (const [i,status] of ['Unavailable','Confirmed','Inconclusive','Disputed','Conflicting'].entries()) {
    await orderRow(i+1).locator('button').click();
    await page.locator('#order-check h3').getByText(status,{exact:true}).waitFor();
    const details=await page.innerText('#order-check');
    assert.match(details,/Simulated responses/);
    assert.match(details,/risk score and case status unchanged/);
    assert.match(await page.innerText('dialog'),/Below review threshold/);
    if(i===4){
      assert.equal(await page.locator('#order-check .reply').count(),2);
      await Promise.all([page.waitForResponse(r=>r.url().includes('/v2/order-check?')),
        page.getByRole('button',{name:'Refresh responses'}).click()]);
      await page.locator('#order-check h3').getByText('Conflicting').waitFor();
    }
    await close();
  }
  await click('#order-flags');
  await visible('2 results');
  assert.equal(await orderRow(2).count(),0);
  await page.setViewportSize({width:390,height:810});
  await checkWidth();
  await orderRow(5).locator('button').click();
  await page.locator('#order-check .reply').first().waitFor();
  assert.equal(await page.locator('dialog .dialog-body').evaluate(el=>el.scrollWidth<=el.clientWidth),true);
  await close();
  await page.setViewportSize({width:1440,height:900});
  console.log('PASS independent order response history, disputes below threshold and mobile evidence');
  await click('#run');
  await page.selectOption('#preset','session');
  await click('#simulation .primary');
  await visible('2 results');
  await checkWidth();
  for(const id of ['SESSION-01','SESSION-02']){
    await page.getByRole('button',{name:id,exact:true}).click();
    await page.waitForSelector('dialog .session-card');
    const panel=await page.innerText('dialog .session-card');
    assert.match(panel,/Experimental/);
    assert.match(panel,/3 orders · 180 seconds/);
    assert.match(panel,/3,600/);
    assert.match(panel,/Median of 6 sessions/);
    assert.match(panel,/3,000/);
    assert.match(panel,id==='SESSION-02'?/Password sign-in on a new device/:/No qualifying identity change/);
    assert.match(await page.innerText('dialog'),/Below review threshold/);
    await close();
  }
  await page.selectOption('[data-filter=session_filter]','sequence');
  await visible('1 result');
  assert.equal(await page.innerText(first),'SESSION-02');
  const filteredDownload=page.waitForEvent('download');
  await click('#export');
  const exported=await fs.readFile(await (await filteredDownload).path(),'utf8');
  assert.equal(exported.split('\r\n').length,2);
  assert.match(exported,/Experimental session signal/);
  assert.match(exported,/"true","true","3600","3000","new_device_password"/);
  await page.setViewportSize({width:390,height:844});
  await checkWidth();
  await click(first);
  await page.locator('dialog .session-card summary').click();
  assert.equal(await page.locator('dialog .dialog-body').evaluate(el=>el.scrollWidth<=el.clientWidth),true);
  await close();
  console.log('PASS session comparison, sequence filter, evidence and mobile drawer');
  await click('.source-pill');
  await page.selectOption('#source','submitted');
  await click('#workspace .primary');
  await visible('No pending investigations');
  console.log('PASS all replay presets, generation conflict and workspace separation');

  await click('#run');
  await click('[data-do=example]');
  assert.equal(JSON.parse(await page.inputValue('#payload')).order_value,16250);
  const event={event_id:'test-1',account_id:'client-001',session_id:'s',event_type:'API_REQUEST',
    client_id:'api',timestamp:'2026-01-02T10:30:00+05:30'};
  const submit=async text=>{await page.fill('#payload',text);await click('#submit .primary');};
  await submit('{');
  await page.waitForSelector('#dialog-error');
  await submit(JSON.stringify({...event,is_attack:true}));
  await page.waitForFunction(()=>document.querySelector('#dialog-error').innerText.includes('ground-truth'));
  await submit(JSON.stringify(event));
  await page.waitForSelector('.evidence');
  await close();
  await click('#run');
  await submit(JSON.stringify(event));
  await page.waitForSelector('.dialog-body .notice:not([hidden])');
  assert.match(await page.innerText('dialog'),/Duplicate/);
  await close();
  await page.reload();
  await page.fill('#key',key);
  await click('#unlock button');
  await visible('No pending investigations');
  const times=[];
  for(let n=0;n<3;n++){
    const start=performance.now(), account='watch-'+n;
    for(let i=0;i<15;i++){
      const r=await page.request.post(url+'/v2/score',{headers,data:{...event,account_id:account,event_id:'t'+i}});
      assert(r.ok());
    }
    await page.getByRole('button',{name:account,exact:true}).waitFor({timeout:5000});
    times.push(Math.round(performance.now()-start));
  }
  await page.setViewportSize({width:1440,height:900});
  await openCase(page);
  await save(page,'escalated','Escalated from the submitted workspace');
  await visible('Escalated');
  await page.reload();
  await page.fill('#key',key);
  await click('#unlock button');
  await visible('Escalated');
  console.log('PASS malformed input, label rejection, retries, saved status and three warm 15-event bursts to visible case (ms)',times);
  await page.route('**/v2/overview?*',route=>route.abort(),{times:1});
  await click('[data-do=refresh]');
  await page.waitForSelector('#message');
  await click('#message button');
  await page.waitForSelector('#message',{state:'hidden'});
  await page.waitForSelector('.case-table');
  assert.deepEqual(errors,[]);
  console.log('PASS network recovery, no uncaught page errors');
}

(async()=>{
  const browser=await chromium.launch({channel:process.env.BROWSER_CHANNEL || 'chrome'});
  try {await scenario(browser);}
  finally {await browser.close();}
})().catch(error=>{console.error(error);process.exitCode=1;});
