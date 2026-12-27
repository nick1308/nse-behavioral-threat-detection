const {chromium} = require('playwright');
const assert = require('node:assert/strict');

async function check() {
  const browser = await chromium.launch({channel:process.env.BROWSER_CHANNEL || 'chrome'});
  try {
    const page = await browser.newPage();
    const errors = [];
    page.on('pageerror', e=>errors.push(e.message));
    await page.addInitScript(()=>sessionStorage.setItem('sentinel-view','submitted'));
    await page.goto('http://127.0.0.1:'+process.env.SENTINEL_PORT);
    await page.fill('#key',process.env.THREAT_DETECTION_API_KEY);
    await page.click('#unlock button');
    await page.getByRole('button',{name:'desk-0',exact:true}).first().click();
    if (process.argv[2]==='save') {
      await page.selectOption('#status','investigating');
      await page.fill('#note','Check activity with account owner');
      await page.click('#decision');
      await page.locator('dialog').waitFor({state:'hidden'});
      await page.getByText('Investigating',{exact:true}).first().waitFor();
    } else {
      await page.click('[data-tab="2"]');
      await page.getByText('Check activity with account owner',{exact:true}).waitFor();
    }
    assert.deepEqual(errors,[]);
    console.log('PASS dashboard',process.argv[2]);
  } finally {
    await browser.close();
  }
}
check().catch(error=>{console.error(error);process.exitCode=1;});
