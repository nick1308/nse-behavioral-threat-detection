const assert = require('node:assert/strict');
const { chromium } = require('playwright');
const commands = require('node:readline').createInterface({input:process.stdin});
const queue = commands[Symbol.asyncIterator]();
const account = 'SIM-42-000464';

async function run() {
  const browser = await chromium.launch({channel:process.env.BROWSER_CHANNEL || 'chrome'});
  const errors = [];
  const deadline = setTimeout(()=>process.exit(2),300000);
  try {
    const pages = await Promise.all(['overview','accounts'].map(async view => {
      const page = await browser.newPage();
      page.setDefaultTimeout(25000);
      page.on('pageerror', error => errors.push(error.message));
      await page.addInitScript(()=>sessionStorage.setItem('sentinel-view','submitted'));
      await page.goto('http://127.0.0.1:'+process.argv[2]+'/#'+view);
      await page.waitForSelector('#content');
      return page;
    }));
    const [first, second] = pages;
    const open = () => first.getByRole('button',{name:account,exact:true}).first().click();
    for await (const command of queue) {
      if (command === 'edit') {
        await open();
        await first.selectOption('#status','investigating');
        await first.fill('#note','phase seven');
        await first.click('#decision');
        await first.locator('dialog').waitFor({state:'hidden'});
        await second.fill('#search',account);
        await second.waitForFunction(()=>document.querySelector('#found').textContent==='1 results');
        await second.locator('#rows tbody button').first().click();
        await second.waitForSelector('#timeline article');
        await second.keyboard.press('Escape');
        await second.fill('#search','');
        await second.waitForFunction(()=>document.querySelector('#found').textContent==='500 results');
      } else if (command === 'offline' || command === 'recovered') {
        await Promise.all(pages.map(p=>p.waitForSelector('#message',{
          state:command==='offline'?'visible':'hidden'
        })));
        if (command === 'recovered') {
          await Promise.all(pages.map(p=>p.waitForSelector('#connection.good')));
          await first.getByText('Investigating',{exact:true}).first().waitFor();
        }
      } else if (command === 'finished') {
        await first.waitForFunction(
          ()=>document.querySelectorAll('#stats strong')[1]?.textContent==='66,360');
        await open();
        await first.click('[data-tab="2"]');
        await first.getByText('phase seven',{exact:true}).first().waitFor();
        assert.deepEqual(errors,[]);
      } else assert.equal(command,'ready');
      console.log(command);
      if (command === 'finished') break;
    }
  } finally {
    clearTimeout(deadline);
    commands.close();
    await browser.close();
  }
}
run().catch(error=>{console.error(error);process.exit(1);});
