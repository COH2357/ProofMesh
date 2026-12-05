// Optional browser acceptance check. The pytest fixture supplies a temporary Host and credentials over stdin.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const {chromium} = require('playwright');
const {base, privateBase, credential, planner, member, binary, lean} = JSON.parse(fs.readFileSync(0, 'utf8'));

async function checkWorkbenchMathBoundaries(page) {
  await page.evaluate(() => {
    const fraction = '\\frac{' + 'x+'.repeat(90) + 'y}{z}';
    const source = [
      '$$', '```lean', '$$', '```', '正文继续', '',
      '$$', '', '    $$', '    indented code', '',
      '- $$', '  列表项', '', '$$', 'x+y=z', '$$', '',
      '~~使用引理 A~~', '',
      '费用 $50，示例为 `$x$`，公式 $x^2$。', '',
      '费用 $50，公式为$x^2$。数值 $50$。', '', '\\(' + fraction + '\\)',
    ].join('\n');
    const body = renderWorkbenchBody(source);
    body.id = 'workbench-math-check';
    body.style.inlineSize = '260px';
    document.querySelector('#workspace').append(body);
  });
  const body = page.locator('#workbench-math-check');
  await body.locator('.workbench-math').first().waitFor();
  assert.deepEqual(await body.locator('pre code').allTextContents(), ['$$\n', '$$\nindented code\n']);
  assert.equal(await body.getByText('正文继续', {exact: true}).count(), 1);
  assert.equal(await body.locator(':not(pre) > code').textContent(), '$x$');
  assert.equal(await body.locator('s').textContent(), '使用引理 A');
  assert(await body.locator('s').evaluate(el => getComputedStyle(el).textDecorationLine.includes('line-through')));
  const formulas = await body.locator('.workbench-math').evaluateAll(items => items.map(item => item.dataset.tex));
  assert.deepEqual(formulas.slice(0, -1), ['$$\nx+y=z\n$$', '$x^2$', '$x^2$', '$50$']);
  const wide = body.locator('.workbench-math').last();
  assert(await wide.evaluate(el => {
    const body = el.closest('.workbench-body');
    el.scrollLeft = el.scrollWidth;
    return el.clientWidth <= body.clientWidth && el.scrollWidth > el.clientWidth && el.scrollLeft > 0;
  }));
  await body.evaluate(el => el.remove());
}

async function check() {
  const browser = await chromium.launch({executablePath: binary, headless: true});
  try {
    const context = await browser.newContext({reducedMotion:'no-preference', viewport: {width: 390, height: 840},
      permissions: ['clipboard-read', 'clipboard-write']});
    const page = await context.newPage();
    const errors = [];
    page.on('pageerror', error => errors.push(error.message));
    await page.goto(base + '/live');
    const darkMode = page.getByRole('switch', {name:'暗色模式'});
    assert(await darkMode.isChecked());
    await darkMode.focus();
    await darkMode.press('Space');
    await page.reload();
    assert.equal(await darkMode.isChecked(), false);
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme), 'light');
    await darkMode.check();
    assert.equal(await page.evaluate(() => getComputedStyle(document.documentElement).colorScheme), 'dark');
    await page.locator('#live-clock').waitFor();
    const released = await page.locator('#host-version').textContent();
    assert.equal(released, 'v2.12.0');
    assert(await page.locator('#update-banner').isHidden());
    const worker = page.locator('#live-workers tr').filter({hasText:'browser-worker'});
    await worker.getByText('2.6.0 · 可升级', {exact:true}).waitFor();
    const clock = await page.locator('#live-clock').textContent();
    await page.waitForFunction(previous => document.querySelector('#live-clock').textContent !== previous, clock);
    assert.equal(await page.locator('#kpis article').count(), 6);
    const peek = page.locator('#peek-live-runs');
    await peek.locator('b').waitFor({state:'attached'});
    await page.waitForFunction(() => document.querySelector('#peek-live-runs').parentElement.getAnimations().length > 0);
    assert(await peek.evaluate(face => {
      const track = face.parentElement, [slide] = track.getAnimations();
      const {delay, duration} = slide.effect.getTiming();
      slide.pause();
      slide.currentTime = delay + duration / 8;
      return Math.abs(face.getBoundingClientRect().top - track.parentElement.getBoundingClientRect().top) < 1;
    }));
    const liveMotion = page.locator('#live').getByLabel('动态磁贴', {exact:true});
    const workbenchMotion = page.locator('#workspace').getByLabel('工作台动态磁贴', {exact:true});
    await liveMotion.uncheck();
    assert.equal(await workbenchMotion.isChecked(), false);
    assert.equal(await peek.evaluate(face => face.parentElement.getAnimations().length), 0);
    await liveMotion.check();
    assert(await workbenchMotion.isChecked());
    await page.setViewportSize({width:1920, height:1080});
    const hero = page.locator('.overview-hero');
    await page.waitForFunction(() => Math.abs(document.querySelector('.overview-hero').getBoundingClientRect().bottom - innerHeight) < 1);
    const landing = await hero.boundingBox();
    assert.equal(landing.width, (await page.locator('#task-progress').boundingBox()).width);
    assert((await page.locator('#task-progress').boundingBox()).y >= 1080);
    await page.setViewportSize({width:3840, height:2160});
    const wideHero = await hero.boundingBox();
    assert.equal(wideHero.width - landing.width, 3840 - 1920);
    assert.equal((await page.locator('#task-progress').boundingBox()).width, wideHero.width);
    assert.equal((await hero.boundingBox()).height, landing.height);
    assert.equal((await page.locator('.destinations').boundingBox()).width, 3840);
    await page.setViewportSize({width:390, height:840});
    const tasks = page.locator('#live-tasks');
    const toggle = page.locator('#task-progress-details > summary');
    assert(await tasks.isHidden());
    await toggle.click();
    assert(await tasks.isVisible());
    await toggle.press('Enter');
    assert(await tasks.isHidden());
    const progressTile = page.locator('.tile[href="#live/task-progress"]');
    for (let click = 0; click < 2; click++) {
      await page.evaluate(() => window.scrollTo(0, 0));
      await progressTile.click();
      await tasks.waitFor({state: "visible"});
      await page.waitForFunction(() => document.activeElement.id === 'task-progress' &&
        Math.abs(document.activeElement.getBoundingClientRect().top - 68) <= 1);
    }
    assert.equal(await page.locator('#live-members').getByText(member, {exact: true}).count(), 1);
    for (const table of ['#live-provers', '#live-models']) {
      await page.locator(table).getByText('[U]', {exact:true}).waitFor();
    }
    // Rapid tab changes must commit in the click handler, even while the Host is still loading.
    const switching = await context.newPage();
    let resumeSnapshot;
    const pendingSnapshot = new Promise(resolve => { resumeSnapshot = resolve; });
    await switching.route('**/api/cluster/live*', async route => { await pendingSnapshot; await route.fulfill({status:503, body:'{}'}); });
    await switching.goto(base + '/live');
    try {
      const visited = await switching.evaluate(() => {
        const nav = document.querySelector('.destinations');
        window.scrollTo(0, 400);
        return ['invite','admin','workbench','live'].map(id => {
          nav.querySelector(`a[href="#${id}"]`).click();
          const panel = document.getElementById(id === 'live' ? 'live-board' : id);
          const [slide] = panel.getAnimations();
          slide.pause();
          slide.currentTime = 0;
          const start = new DOMMatrixReadOnly(getComputedStyle(panel).transform).m41;
          slide.currentTime = slide.effect.getTiming().duration / 2;
          const middle = new DOMMatrixReadOnly(getComputedStyle(panel).transform).m41;
          return {selected:nav.querySelector('[aria-current]').hash, visible:!!panel.getClientRects().length,
            top:nav.getBoundingClientRect().top, start, middle, animations:panel.getAnimations().length, entrance:panel.classList.contains('start-enter')};
        });
      });
      assert.deepEqual(visited.map(view => view.selected), ['#invite','#admin','#workbench','#live']);
      assert.deepEqual(visited.map(view => Math.sign(view.start)), [1,1,-1,-1]);
      assert.deepEqual(visited.map(view => view.entrance), [false,false,false,true]);
      for (const view of visited) {
        assert(view.visible && view.top === 0 && view.animations === 1);
        assert(Math.abs(view.start) > 32 && view.middle / view.start > 0 && view.middle / view.start < 1);
      }
      await switching.evaluate(() => window.addEventListener('hashchange', () => {
        const panel = document.querySelector(location.hash === '#live' ? '#live-board' : location.hash);
        const [slide] = panel.getAnimations();
        window.historyDirection = Math.sign(new DOMMatrixReadOnly(slide.effect.getKeyframes()[0].transform).m41);
      }));
      await switching.goBack();
      await switching.waitForFunction(() => window.historyDirection === 1);
      await switching.goForward();
      await switching.waitForFunction(() => window.historyDirection === -1);
      await switching.emulateMedia({reducedMotion:'reduce'});
      await switching.locator('nav a[href="#admin"]').click();
      assert.equal(await switching.evaluate(() => document.getAnimations().length), 0);
    } finally {
      resumeSnapshot();
      await switching.unrouteAll({behavior:'wait'});
      await switching.close();
    }
    // Sample the browser's actual transition when navigation commits, even on a slow test runner.
    await page.evaluate(() => window.addEventListener('hashchange', () => {
      window.panelOffsets = document.getAnimations().filter(animation =>
        ['live-board', 'tier-guide', 'workbench'].includes(animation.effect.target.id)
      ).map(animation => new DOMMatrixReadOnly(animation.effect.getKeyframes()[0].transform).m41);
    }));
    const guideLink = page.getByRole('link', {name:'模型分级指南'});
    await guideLink.focus();
    const guideScroll = await page.evaluate(() => window.scrollY);
    await guideLink.press('Enter');
    await page.getByRole('rowheader', {name:/^S\s*前沿$/}).waitFor();
    assert.deepEqual(await page.evaluate(() => window.panelOffsets.map(Math.sign)), [1]);
    assert.equal(await page.locator('#tier-rubric tbody tr').count(), 5);
    assert.deepEqual(await page.locator('#tier-rubric tbody tr').nth(3).locator('td').allTextContents(),
      ['约60%', '约40%', '30%']);
    assert.equal(await page.locator('nav [aria-current]').textContent(), '集群概览');
    await page.getByText('各档示例模型与评测来源').click();
    await page.locator('#tier-rubric').getByText(/gpt-6.2-astra/).waitFor();
    await page.getByRole('link', {name:'返回在线证明成员'}).click();
    await page.waitForFunction(() => document.activeElement.id === 'open-tiers');
    assert.deepEqual(await page.evaluate(() => window.panelOffsets.map(Math.sign)), [-1]);
    assert(Math.abs(await page.evaluate(() => window.scrollY) - guideScroll) <= 1);
    await page.emulateMedia({reducedMotion:'reduce'});
    assert.equal(await peek.evaluate(face => face.parentElement.getAnimations().length), 0);
    assert.equal(await page.locator('#browser-injection').count(), 0);
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await page.locator('#live-tasks button').last().click();
    await page.getByText('请输入有效的访问令牌以连接 Host').waitFor();
    assert.deepEqual(await page.evaluate(() => window.panelOffsets), []);
    assert(await page.locator('#workspace').isHidden());
    await page.locator('#token').fill(credential);
    await page.getByRole('button', {name:'连接', exact:true}).click();
    await page.locator('#workspace').waitFor();
    assert(await workbenchMotion.isHidden());
    await page.emulateMedia({reducedMotion:'no-preference'});
    await workbenchMotion.uncheck();
    assert.equal(await liveMotion.isChecked(), false);
    await workbenchMotion.check();
    assert(await liveMotion.isChecked());
    await page.emulateMedia({reducedMotion:'reduce'});
    assert.equal(await page.locator('#tasks').inputValue(), 'second');
    assert.equal(await page.locator('#note-kind').inputValue(), 'planner_broadcast');
    const answers = ['hard', 'A'];
    const routingDialog = dialog => dialog.accept(answers.shift());
    page.on('dialog', routingDialog);
    await page.getByRole('button', {name:'调整分级'}).click();
    await page.locator('#nodes').getByText('≥A', {exact:true}).waitFor();
    page.off('dialog', routingDialog);
    await page.locator('#queue-model').fill('gpt-6.2-astra');
    await page.locator('#queue-model').press('Tab');
    await page.locator('#queue').getByText('攻坚 hard').waitFor();
    await page.locator('#queue').getByText('≥A').waitFor();
    await page.getByRole('link', {name:'管理员', exact:true}).click();
    const focus = page.locator('#goldbach-panel');
    await focus.getByLabel('启用自动攻关').uncheck();
    const savedPause = page.waitForResponse(r => r.url().endsWith('/api/admin/settings') && r.request().method() === 'POST');
    await focus.getByRole('button', {name:'保存攻关设置'}).click();
    const pauseResult = await (await savedPause).json();
    assert.deepEqual(pauseResult.value.task_ids, ['L-temporarily-absent']);
    assert.equal(pauseResult.value.enabled, false);
    await focus.getByLabel('启用自动攻关').check();
    await focus.getByLabel('同时攻关题数').fill('1');
    await focus.getByLabel('选题方式').selectOption('manual');
    await focus.getByLabel('候选题', {exact:true}).selectOption('L-demo-two');
    await focus.getByRole('button', {name:'加入清单'}).click();
    assert.equal(await focus.getByLabel('按优先顺序填写题号').inputValue(), 'L-temporarily-absent\nL-demo-two');
    await focus.getByRole('button', {name:'保存攻关设置'}).click();
    await page.locator('#goldbach-feedback').getByText('已保存，下次网关同步时生效。').waitFor();
    await focus.getByRole('button', {name:'恢复网关默认值'}).click();
    await page.waitForFunction(() => document.querySelector('#goldbach-panel input[type=number]').value === '3');
    assert(await focus.getByLabel('按优先顺序填写题号').isHidden());
    const tiers = page.getByLabel('模型分级覆盖', {exact:true});
    const tierForm = tiers.locator('..');
    const applyTiers = tierForm.getByRole('button', {name:'应用'});
    const resetTiers = tierForm.getByRole('button', {name:'恢复启动值'});
    const writes = [];
    page.on('request', req => {
      if (req.method() === 'POST' && req.url().endsWith('/api/admin/settings')) writes.push(req.postDataJSON());
    });
    async function applyRules(raw) {
      await tiers.fill(raw);
      await applyTiers.click();
      await page.waitForFunction(() => !document.querySelector('#setting-tier_overrides').disabled);
    }
    await applyRules('{"sample":"A"}');
    for (const raw of ['null', '[]', '123', '"sample"', 'true', '{']) {
      await applyRules(raw);
      await page.getByText('请输入有效的 JSON 对象。', {exact:true}).waitFor();
    }
    assert.deepEqual(writes.map(w => w.value), [{sample:'A'}]);
    await applyRules('{}');
    await applyRules('{"sample":"B"}');
    await resetTiers.click();
    await page.waitForFunction(() => !document.querySelector('#setting-tier_overrides').disabled);
    assert.deepEqual(writes.map(w => w.value), [{sample:'A'}, {}, {sample:'B'}, null]);
    const account = page.getByLabel('Goldbach 提交账号');
    await account.fill('fixture-team');
    await account.locator('..').getByRole('button', {name:'应用'}).click();
    await page.locator('#admin-controls').getByText('当前 fixture-team · 启动值').waitFor();
    const claimMode = page.getByLabel('Goldbach 自动认领与提交');
    await claimMode.selectOption('on_progress');
    await claimMode.locator('..').getByRole('button', {name:'应用'}).click();
    await page.locator('#admin-controls').getByText('当前 拆题通过或叶子被证明时认领 · 启动值 关闭自动认领和提交').waitFor();
    const cap = page.getByLabel('Planner 优先级上限');
    await cap.fill('61');
    await cap.locator('..').getByRole('button', {name:'应用'}).click();
    await page.locator('#admin-feedback').getByText('Planner 优先级上限已更新。').waitFor();
    await page.locator('#admin-controls').getByText('当前 61 · 启动值 80').waitFor();
    assert(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth));
    await cap.locator('..').getByRole('button', {name:'恢复启动值'}).click();
    await page.locator('#admin-controls').getByText('当前 80 · 启动值 80').waitFor();
    const overview = '**/api/admin/overview';
    await page.route(overview, route => route.fulfill({status:503, json:{reload_status:'pending'}}));
    await page.evaluate(() => update());
    await page.locator('#admin-access').getByText('正在重载部署配置，等待当前请求结束。').waitFor();
    assert(await cap.isVisible());
    await page.unroute(overview);
    await page.evaluate(() => update());
    assert(await page.locator('#admin-access').isHidden());
    await page.getByRole('button', {name:'退出管理'}).click();
    assert.equal(await page.locator('#admin-controls input').count(), 0);
    await page.locator('#token').fill(credential);
    await page.getByRole('button', {name:'连接', exact:true}).click();
    await cap.waitFor();
    const direct = await context.newPage();
    await direct.goto(base + '/admin');
    await direct.locator('#admin-content').waitFor();
    await direct.reload();
    await direct.locator('#admin-content').waitFor();
    const saved = await page.evaluate(() => JSON.parse(localStorage.getItem(tokenStorageKey)));
    assert.equal(saved.token, credential);
    assert(Math.abs(saved.expiresAt - Date.now() - 7 * 86400000) < 60000);
    const expired = await browser.newPage();
    await expired.goto(base + '/admin');
    for (const value of [credential, JSON.stringify({token:credential}), JSON.stringify({...saved, expiresAt:Date.now() - 1})]) {
      await expired.evaluate(value => localStorage.setItem(tokenStorageKey, value), value);
      await expired.reload();
      assert.equal(await expired.locator('#token').inputValue(), '');
      assert.equal(await expired.evaluate(() => localStorage.getItem(tokenStorageKey)), null);
      assert(await expired.locator('#admin-content').isHidden());
    }
    await expired.close();
    assert(!(await context.cookies(base)).some(c => c.name.startsWith('proofmesh_token_')));
    await direct.close();
    await page.getByRole('link', {name:'任务工作台', exact:true}).click();
    await page.locator('#tasks').selectOption('second');
    await page.locator('#workspace').waitFor();
    const prelude = page.locator('#shared');
    const source = prelude.locator('#prelude');
    const expandSource = prelude.getByRole('button', {name:/共享前置声明/});
    await expandSource.click();
    assert.equal(await source.locator('.lean-kw').textContent(), 'abbrev');
    assert((await source.textContent()).includes('→\n'));
    await prelude.getByRole('button', {name:'复制源码'}).click();
    const original = 'abbrev BrowserImplication := True → True';
    assert.equal(await page.evaluate(() => navigator.clipboard.readText()), original);
    await prelude.getByRole('button', {name:'原始单行'}).click();
    assert.equal(await source.textContent(), original);
    await expandSource.click();
    assert(await source.isHidden());
    await checkWorkbenchMathBoundaries(page);
    const visitor = await browser.newPage();
    await visitor.goto(base + '/live');
    await visitor.locator('#live-notes').getByText('暂无公告').waitFor();
    const content = '<b>请核对第二个节点的假设</b>';
    await page.locator('#note-node').selectOption('secondRoot');
    await page.locator('#note-content').fill(content);
    await page.getByRole('button', {name:'发布公告'}).click();
    await page.locator('#task-notes').getByText(content, {exact:true}).waitFor();
    assert.equal(await page.locator('#task-notes b').count(), 0);
    await visitor.bringToFront();
    await visitor.locator('#live-notes').getByText('共 1 条公告', {exact:true}).waitFor();
    assert.equal(await visitor.getByText(content, {exact:true}).count(), 0);
    assert(await visitor.locator('#toggle-live-notes').isHidden());
    await page.getByRole('link', {name:'集群概览', exact:true}).click();
    const note = page.locator('#live-notes details').filter({hasText:content});
    await note.locator('summary').waitFor();
    assert(await note.locator('pre').isHidden());
    await page.getByRole('button', {name:'展开全部', exact:true}).click();
    assert.equal(await note.locator('pre').textContent(), content);
    assert(await note.locator('pre').isVisible());
    await page.getByRole('button', {name:'全部折叠', exact:true}).click();
    assert(await note.locator('pre').isHidden());
    await page.getByRole('link', {name:'任务工作台', exact:true}).click();
    await page.locator('#tasks').selectOption('second');
    // Switch fields during the delay to exercise the second focus check before reload.
    const [major, minor] = released.slice(1).split('.').map(Number);
    let hostVersion = `${major}.${minor + 1}.0`;
    await visitor.route('**/api/cluster/live*', async route => {
      const response = await route.fetch();
      const body = await response.json();
      body.runtime.version = hostVersion;
      await route.fulfill({response, json:body});
    });
    await visitor.locator('#update-banner').getByText('v' + hostVersion, {exact:false}).waitFor();
    await visitor.locator('#token').fill('draft');
    await visitor.waitForTimeout(1700);
    assert.equal(await visitor.locator('#token').inputValue(), 'draft');
    await Promise.all([visitor.waitForEvent('load'), visitor.getByRole('button', {name:'立即刷新'}).click()]);
    await visitor.locator('#host-version').getByText('v' + hostVersion, {exact:true}).waitFor();
    assert(await visitor.locator('#update-banner').isHidden());
    hostVersion = `${major}.${minor + 2}.0`;
    await visitor.locator('#update-banner').getByText('v' + hostVersion, {exact:false}).waitFor();
    await visitor.waitForEvent('load');
    await visitor.locator('#host-version').getByText('v' + hostVersion, {exact:true}).waitFor();
    assert(await visitor.locator('#update-banner').isHidden());
    await visitor.close();
    const dashboard = await (await page.request.get(base + '/live')).text();
    assert(!/innerHTML|outerHTML|insertAdjacentHTML|sessionStorage/.test(dashboard));
    if (lean) {
      const path = base + '/api/tasks/second/proposals';
      const headers = {Authorization:'Bearer ' + credential};
      const rationale = '<b id="proposal-injection">保留已有证明</b>';
      for (const [label, status] of [['拒绝', 'REJECTED'], ['采纳重拆', 'APPROVED']]) {
        const response = await page.request.post(path, {headers, data:{
          target_node_id:'secondRoot', glue_proof:'by exact NewStep', rationale,
          child_specs:[{node_id:'NewStep', statement:'True'}]
        }});
        assert.equal(response.status(), 201);
        const {proposal} = await response.json();
        await page.locator('#refresh').click();
        await page.locator('#proposals').getByText(rationale, {exact:true}).waitFor();
        assert.equal(await page.locator('#proposal-injection').count(), 0);
        if (status === 'APPROVED') {
          await page.locator('#proposals').getByLabel('小例检查', {exact:false}).fill('NewStep is True, witnessed by True.intro');
          await page.locator('#proposals').getByLabel('处置理由').fill('Accept the checked child');
        }
        const [review] = await Promise.all([page.waitForResponse(r => r.url().endsWith('/review')),
          page.locator('#proposals').getByRole('button', {name:label}).click()]);
        assert.equal(review.status(), 200, await review.text());
        await page.locator('#proposals').getByText('暂无待审提案').waitFor();
        const listed = await (await page.request.get(path + '?status=' + status, {headers})).json();
        assert(listed.proposals.some(p => p.proposal_id === proposal.proposal_id));
      }
      await page.locator('#nodes').getByText('NewStep', {exact:true}).first().waitFor();
    }
    await page.locator('#tasks').selectOption('first');
    const proving = page.locator('#nodes .in-proof');
    await proving.waitFor();
    assert(!(await proving.evaluate(card => card.open)));
    assert((await proving.locator(':scope > summary').textContent()).includes(member));
    assert(await proving.locator('.node-lease').isVisible());
    assert(await proving.getByText('无活跃租约', {exact:true}).isHidden());
    assert(await page.locator('#nodes > details:not(.in-proof)').first().getByText('无活跃租约', {exact:true}).isVisible());
    await page.getByLabel('仅看在证节点').check();
    assert.equal(await page.locator('#nodes > details:visible').count(), 1);
    await proving.locator(':scope > summary').press('Enter');
    assert(await proving.locator('pre').isVisible());
    await page.getByLabel('仅看在证节点').uncheck();
    assert(await page.locator('#nodes > details:not([name]) .node-statement').isVisible());
    await page.getByRole('button', {name:'查看待决事项'}).click();
    await page.locator('#research-results summary').click();
    const adopt = page.getByRole('button', {name:'采用并检查胶水'});
    await adopt.waitFor();
    await page.route('**/candidates/*/adopt', route => route.fulfill({
      status:200, json:{ok:false, errors:['Lean rejected candidate glue', 'expected True']}
    }));
    await adopt.click();
    await page.locator('#message').getByText('Lean rejected candidate glue expected True', {exact:true}).waitFor();
    assert(await adopt.isEnabled());
    page.once('dialog', dialog => dialog.dismiss());
    await page.getByRole('button', {name:'退回原工单修订'}).click();
    assert(await adopt.isVisible());

    const owner = await browser.newPage();
    await owner.goto(base + '/live#workbench/first');
    await owner.locator('#token').fill(planner);
    await owner.getByRole('button', {name:'连接', exact:true}).click();
    await owner.getByRole('button', {name:'查看待决事项'}).click();
    const details = owner.locator('#research-results details');
    await details.locator('summary').click();
    const ownerAdopt = details.getByRole('button', {name:'采用并检查胶水'});
    for (const isError of [true, false]) {
      const diagnostic = 'Lean rejected candidate glue (isError=' + isError + ')';
      await owner.route('**/mcp', route => {
        const request = route.request().postDataJSON();
        assert.equal(request.params.name, 'apply_exploration_candidate');
        const text = JSON.stringify({ok:false, errors:[diagnostic]});
        return route.fulfill({json:{jsonrpc:'2.0', id:request.id,
          result:{isError, content:[{type:'text', text}]}}});
      }, {times:1});
      await ownerAdopt.click();
      await owner.locator('#message').getByText(diagnostic, {exact:true}).waitFor();
      assert(await ownerAdopt.isEnabled());
      assert(await details.evaluate(detail => detail.open));
    }
    await owner.close();
    await page.getByRole('link', {name: '成员接入'}).click();
    assert.equal(await page.locator('#invite-url').inputValue(), base);
    const count = page.getByRole('spinbutton', {name:'提供 Agent 数量 / Parallel Agents'});
    await page.locator('#agent-summary').getByText(/已启用 1 个/).waitFor();
    assert.equal(await count.inputValue(), '1');
    await page.locator('#invite-role').selectOption('verifier');
    assert(await count.isVisible());
    await page.locator('#invite-role').selectOption('prover');
    await page.locator('#invite-url').fill('https://contributors.example/team/');
    for (const [client, expected] of [['codex', 'proofmesh provide --url https://contributors.example/team '],
      ['cursor', 'proofmesh-mcp-stdio --url https://contributors.example/team/mcp --agent-slot 1']]) {
      await page.locator('#invite-client').selectOption(client);
      await page.locator('[data-copy="provide-command"]').click();
      const copied = await page.evaluate(() => navigator.clipboard.readText());
      assert.equal(copied, await page.locator('#provide-command').textContent());
      assert(copied.startsWith(expected), copied);
    }
    await page.locator('#invite-url').fill('file:///invalid');
    assert.equal(await page.locator('#provide-command').textContent(), '');
    assert(await page.locator('[data-copy="provide-command"]').isDisabled());
    await page.locator('#invite-url').fill(base);
    await page.locator('#invite-client').selectOption('codex');
    await count.fill('3');
    await page.getByRole('button', {name:'应用数量'}).click();
    await page.locator('#agent-summary').getByText(/已启用 3 个，实际在线 0 个/).waitFor();
    assert.equal(await page.locator('#agent-list').getByText('离线', {exact:true}).count(), 3);
    const headers = {Authorization:'Bearer ' + credential};
    const url = base + '/api/me/agents';
    const first = await (await page.request.post(url + '/attach', {headers, data:{slot:1}})).json();
    await page.locator('#agent-list').getByText('空闲', {exact:true}).waitFor();
    await page.locator('#agent-list').getByRole('button', {name:'停用 ' + first.agent_id, exact:true}).click();
    await page.locator('#agent-list').getByText('空闲 · 正在停用').waitFor();
    await page.request.post(url + '/heartbeat', {headers:{Authorization:'Bearer ' + first.token}, data:{}});
    for (const box of (await page.locator('#agent-list input:enabled').all())) await box.check();
    await page.getByRole('button', {name:'停用选中'}).click();
    await page.locator('#agent-summary').getByText(/已启用 0 个，实际在线 0 个/).waitFor();
    assert((await page.locator('#provide-command').textContent()).includes('proofmesh provide'));
    await page.locator('#invite-member').fill('bob');
    assert.equal(await page.locator('#invite-model').inputValue(), '');
    assert(await page.locator('[data-copy="agent-prompt"]').isDisabled());
    assert(await page.locator('[data-copy="join-command"]').isEnabled());
    await page.locator('#invite-model').fill('gpt-6.2-astra');
    await page.locator('#invite-task').fill('second');
    const proxyInstall = '-m pip install --no-deps git+https://github.com/zhu-chen/ProofMesh.git@v2.12.0';
    for (const [client, command] of [['codex','codex mcp add'],['claude-code','claude mcp add-json'],['cursor',null],['continue',null]]) {
      await page.locator('#invite-client').selectOption(client);
      const setup = await page.locator('#join-command').textContent();
      const config = await page.locator('#client-config').textContent();
      const configSection = page.locator('#client-config-section');
      assert(setup.includes('/tmp/proofmesh-sandbox'));
      if (command) {
        assert(setup.includes(command));
        assert(await configSection.isHidden());
        assert.equal(config, '');
      } else {
        assert(!setup.includes('mcpServers') && !setup.includes('- name: proofmesh'));
        assert(await configSection.isVisible());
        assert(config.includes(client === 'continue' ? 'mcpServers:' : '"mcpServers"'));
        assert((await page.locator('#client-config-path').textContent()).includes(client === 'continue' ? '.continue/config.yaml' : '.cursor/mcp.json'));
      }
      const promptText = await page.locator('#agent-prompt').textContent();
      assert(!/pip install|codex mcp add|claude mcp add-json/.test(promptText));
      if (client === 'claude-code') assert(setup.includes('--disallowedTools') && setup.includes('mcp__proofmesh__*'));
      if (client === 'codex') assert(setup.includes('--sandbox read-only') && setup.includes('--disable shell_tool'));
      if (client === 'cursor') {
        assert(setup.includes('python3 ' + proxyInstall));
        assert.equal(await page.locator('#windows-command').textContent(), 'python ' + proxyInstall);
      }
      assert(promptText.includes('task_ids=["second"]'));
      assert(promptText.includes('https://github.com/zhu-chen/ProofMesh'));
      assert(promptText.includes('UNTRUSTED_PEER_DATA'));
      for (const field of ['task_bulletin', 'list_notes', 'post_note', 'untrusted_peer']) assert(promptText.includes(field));
      assert(promptText.includes('propose_replan'));
      assert(promptText.includes('S、A 档模型在开始证明子引理前'));
      assert(promptText.includes('没有低档算力时，直接写完整证明'));
      assert(promptText.includes('keep_hole'));
      assert(promptText.includes('PROOFMESH_TOKEN') && promptText.includes('get_model_tiers'));
    }
    await page.locator('#invite-client').selectOption('codex');
    const modelField = page.locator('#invite-model');
    const suggestions = await modelField.evaluate(field => Array.from(field.list.options, option => option.value));
    for (const model of ['minimax-m4', 'minimax-m3.1-flash', 'minimax-m3']) {
      assert(suggestions.includes(model));
      await modelField.fill(model);
      assert((await page.locator('#agent-prompt').textContent()).includes('model_id=' + model + '，'));
    }
    await modelField.fill('my-custom-model');
    assert((await page.locator('#agent-prompt').textContent()).includes('model_id=my-custom-model，'));
    await page.locator('#invite-url').fill('https://team.example.org/proofmesh');
    const windowsCommand = await page.locator('#windows-command').textContent();
    assert(windowsCommand.startsWith('codex mcp add proofmesh --url https://team.example.org/proofmesh/mcp'));
    assert(!windowsCommand.includes("'"));
    assert(await page.locator('#windows-command-section').isVisible());
    await page.locator('#invite-client').selectOption('claude-code');
    assert((await page.locator('#windows-command').textContent()).includes('scope user proofmesh "'));
    await page.locator('#invite-role').selectOption('prover');
    await page.locator('#invite-client').selectOption('cursor');
    assert(await page.locator('#windows-command-section').isVisible());
    await page.locator('#invite-url').fill(base);
    for (const role of ['planner', 'planner+verifier', 'researcher', 'researcher+verifier', 'prover+verifier', 'verifier']) {
      await page.locator('#invite-role').selectOption(role);
      const installs = (await page.locator('#join-command').textContent()).split('\n').filter(line => line.includes('-m pip install'));
      assert.equal(installs.length, 1);
      assert(installs[0].includes(role === 'verifier' ? '@v2.12.0' : proxyInstall));
      if (role === 'verifier') {
        const prompt = await page.locator('#agent-prompt').textContent();
        assert(!prompt.includes('MCP') && prompt.includes('/api/health') && prompt.includes('/api/verifiers'));
        assert.equal(await page.locator('#client-config').textContent(), '');
        assert(await page.locator('#model-field').isHidden());
      }
      if (role.startsWith('researcher')) {
        const prompt = await page.locator('#agent-prompt').textContent();
        assert(prompt.includes('list_exploration') && prompt.includes('claim_exploration'));
        assert(prompt.includes('delegation_token') && prompt.includes('submit_exploration_candidate'));
        assert((await page.locator('#admin-command').textContent()).includes("--provers 'bob'"));
      }
      if (role.startsWith('planner')) {
        const prompt = await page.locator('#agent-prompt').textContent();
        assert(prompt.includes('元认知层') && prompt.includes('[meta]'));
        const defaultPrompt = await page.evaluate(() => {
          PM_METACOGNITION = false;
          buildInvite();
          const text = document.querySelector('#agent-prompt').textContent;
          PM_METACOGNITION = true;
          buildInvite();
          return text;
        });
        assert(defaultPrompt.includes('研究型 Planner 通用调度提示词'));
        assert(!defaultPrompt.includes('元认知层'));
        assert(prompt.includes('get_metacognition_report') && prompt.includes('预测覆盖率'));
        assert(prompt.includes('set_node_routing') && prompt.includes('difficulty="chore"'));
        assert(prompt.includes('keep_children') && prompt.includes('Web Console'));
        assert(prompt.includes('recent_notes') && prompt.includes('post_note(kind="planner_broadcast")'));
      }
      if (role.includes('verifier')) {
        await page.locator('#invite-own').check();
        const worker = await page.locator('#join-command').textContent();
        assert(worker.includes('--only-own') && worker.includes('${PROOFMESH_TOKEN:?'));
        assert(!worker.includes('PROOFMESH_INVITE_TOKEN'));
        await page.locator('#invite-own').uncheck();
        const inherited = await page.locator('#join-command').textContent();
        assert(!inherited.includes('--only-own') && !inherited.includes('--no-only-own'));
        const sharingGuide = await page.locator('#agent-prompt').textContent();
        assert(sharingGuide.includes('设为可信算力') && sharingGuide.includes('--no-only-own'));
      }
      const admin = await page.locator('#admin-command').textContent();
      assert(admin.includes("'bob'") && admin.includes('proofmesh init-tokens'));
      assert(!(await page.locator('#invite').textContent()).includes(credential));
    }
    await page.locator('#invite-role').selectOption('prover');
    await page.locator('#invite-client').selectOption('cursor');
    await page.locator('[data-copy="join-command"]').click();
    const clipboardText = async () => (await page.evaluate(() => navigator.clipboard.readText())).replaceAll('\r\n', '\n');
    assert.equal(await clipboardText(), await page.locator('#join-command').textContent());
    await page.locator('[data-copy="client-config"]').click();
    assert.equal(await clipboardText(), await page.locator('#client-config').textContent());
    await page.locator('#invite-client').selectOption('codex');
    await page.locator('[data-copy="windows-command"]').click();
    assert.equal(await clipboardText(), await page.locator('#windows-command').textContent());
    await page.locator('#invite-url').fill('https://name:private@example.invalid');
    assert(await page.locator('[data-copy="join-command"]').isDisabled());
    assert(await page.locator('[data-copy="client-config"]').isDisabled());
    assert(await page.locator('[data-copy="windows-command"]').isDisabled());
    // The local verifier Host handles proofs itself; even a Linux invite omits Worker membership.
    const local = await context.newPage();
    await local.addInitScript(() => Object.defineProperty(navigator, 'userAgentData', {value: {platform:'Linux'}}));
    const localInvite = await page.request.post(base + '/api/admin/invites', {
      headers:{Authorization:'Bearer ' + credential}, data:{role:'prover'}
    });
    assert.equal(localInvite.status(), 201);
    const {code} = await localInvite.json();
    await local.goto(base + '/join#invite?code=' + encodeURIComponent(code));
    await local.waitForURL('**/join/form#invite');
    assert(await local.locator('#redeem-role-verifier').isDisabled());
    assert(!(await local.locator('#redeem-role-verifier').isChecked()));
    await local.locator('#redeem-member').fill('local-prover');
    await local.locator('#redeem-submit').click();
    await local.locator('#redeem-result').waitFor();
    assert.equal(await local.locator('#invite-role').inputValue(), 'prover');
    assert(!(await local.locator('#join-command').textContent()).includes('verifier-worker'));
    await local.close();

    // Private Host with remote workers. The invitation itself bootstraps the guest's credentials.
    // Strip the configured proxy mount before passing requests to the real private Host.
    // Root paths intentionally fail so dropping the prefix cannot pass this flow.
    const mount = '/team';
    const guestContext = await browser.newContext({permissions:['clipboard-read','clipboard-write']});
    const mountedHost = async route => {
      const upstream = new URL(route.request().url());
      if (!upstream.pathname.startsWith(mount + '/')) return route.fulfill({status:404, body:'outside mount'});
      upstream.pathname = upstream.pathname.slice(mount.length);
      const response = await route.fetch({url:upstream.href});
      if (upstream.pathname === '/api/invites/redeem' && route.request().postDataJSON()?.member_id === 'dual-workflow') {
        assert.equal(response.status(), 201);
        await route.fulfill({response, json:{...await response.json(), verifier_admission:true}});
      } else {
        await route.fulfill({response});
      }
    };
    for (const profile of [context,guestContext]) await profile.route(privateBase + '/**', mountedHost);
    await page.goto(privateBase + mount + '/admin#invite');
    await page.locator('#token').fill(credential);
    await page.getByRole('button', {name:'连接', exact:true}).click();
    const panel = page.locator('#admin-invites-panel');
    await panel.waitFor();
    assert.equal(await panel.locator('#create-uses').inputValue(), '20');
    assert.deepEqual(await panel.locator('#create-role option').evaluateAll(opts => opts.map(o => o.value)), ['prover', 'planner']);
    await panel.locator('#create-role').selectOption('planner');
    assert.equal(await panel.locator('#create-uses').inputValue(), '1');
    await panel.locator('#create-role').selectOption('prover');
    assert.equal(await panel.locator('#create-uses').inputValue(), '20');
    await panel.locator('#create-note').fill('<b id="invite-injection">invite</b>');
    await panel.getByRole('button', {name:'生成邀请码（免重启生效）'}).click();
    await panel.locator('#created-result').waitFor();
    await panel.locator('[data-copy="created-url"]').click();
    const link = await page.evaluate(() => navigator.clipboard.readText());
    assert.equal(new URL(link).pathname, mount + '/join');
    for (const [platform, ua, expected] of [
      ['Linux x86_64', 'Linux', true], ['Win32', 'Windows NT', false],
      ['MacIntel', 'Mac OS X', false], ['Linux armv8l', 'Linux; Android', false]
    ]) {
      const visitor = await guestContext.newPage();
      await visitor.addInitScript(({platform, ua}) => {
        Object.defineProperty(navigator, 'userAgentData', {value: undefined});
        Object.defineProperty(navigator, 'platform', {value: platform});
        Object.defineProperty(navigator, 'userAgent', {value: ua});
      }, {platform, ua});
      await visitor.goto(link);
      await visitor.waitForURL('**/join/form#invite');
      assert.equal(await visitor.locator('#redeem-role-verifier').isChecked(), expected);
      if (expected) {
        await visitor.locator('#redeem-role-verifier').uncheck();
        await visitor.getByRole('link', {name:'任务工作台', exact:true}).click();
        await visitor.getByRole('link', {name:'成员接入', exact:true}).click();
        assert.equal(await visitor.locator('#redeem-role-verifier').isChecked(), false);
      }
      await visitor.close();
    }
    const compute = await guestContext.newPage();
    await compute.goto(link);
    await compute.locator('#redeem-member').fill('compute-only');
    await compute.locator('#redeem-role-prover').uncheck();
    await compute.locator('#redeem-role-verifier').check();
    await compute.locator('#redeem-submit').click();
    const scopeNote = compute.locator('#redeem-verifier-scope');
    await scopeNote.waitFor();
    for (const text of ['仅可验证本人草稿', '--no-only-own', '--admission shared']) {
      assert((await scopeNote.textContent()).includes(text));
    }
    const computePrompt = await compute.locator('#agent-prompt').textContent();
    assert(computePrompt.includes('当前可领取的作业范围') && computePrompt.includes('有效准入会话'));
    const computeToken = await compute.locator('#redeem-token').textContent();
    await compute.locator('#token').fill(computeToken);
    await compute.getByRole('button', {name:'连接', exact:true}).click();
    await compute.locator('#identity').getByText(/compute-only/).waitFor();
    await compute.locator('#invite-role').selectOption('prover');
    assert(await compute.locator('#provided-agents').isHidden());
    await compute.getByRole('button', {name:'清除令牌'}).click();
    await compute.close();

    const guest = await guestContext.newPage();
    guest.on('pageerror', error => errors.push(error.message));
    await guest.goto(link);
    await guest.waitForURL('**/join/form#invite');
    assert(await guest.locator('#admin-invites-panel').isHidden());
    assert(await guest.locator('#redeem-role-planner-wrap').isHidden());
    assert(await guest.locator('#ordinary-invite-guide').isVisible());
    assert(await guest.locator('#advanced-invite-guide').isHidden());
    assert((await guest.locator('#redeem-code').inputValue()).startsWith('pmi_'));
    const promptText = guest.locator('#join-prompt');
    assert(await promptText.isHidden());
    const summary = guest.getByText('查看加入提示词', {exact:true});
    await summary.press('Enter');
    assert(await promptText.isVisible());
    await summary.press('Enter');
    await guest.getByRole('button', {name:'复制加入提示词'}).click();
    const joinPrompt = await guest.evaluate(() => navigator.clipboard.readText());
    assert.equal(joinPrompt, await promptText.textContent());
    assert(await promptText.isHidden());
    const copyBanner = guest.locator('#copy-banner');
    await copyBanner.waitFor();
    assert.equal(await copyBanner.textContent(), '已复制');
    for (const field of [privateBase + mount, '表单使用已填好的邀请码', '成员 ID', '实际使用的完整模型 ID', 'Researcher', 'C/U', 'WSL', '/api/invites/redeem']) {
      assert(joinPrompt.includes(field));
    }
    assert(!joinPrompt.includes(await guest.locator('#redeem-code').inputValue()));
    await guest.locator('#redeem-member').fill('browser-member');
    await guest.locator('#redeem-role-verifier').check();
    let releaseRedeem;
    const redeemGate = new Promise(resolve => { releaseRedeem = resolve; });
    await guest.route(privateBase + mount + '/api/invites/redeem', async route => {
      const upstream = new URL(route.request().url());
      upstream.pathname = upstream.pathname.slice(mount.length);
      await redeemGate;
      await route.fulfill({response:await route.fetch({url:upstream.href})});
    });
    const redeemRequest = guest.waitForRequest(request =>
      request.method() === 'POST' && request.url().includes('/api/invites/redeem'));
    await guest.locator('#redeem-submit').click();
    await redeemRequest;
    const authSync = await guestContext.newPage();
    await authSync.goto(privateBase + mount + '/live');
    await authSync.locator('#token').fill(credential);
    await authSync.getByRole('button', {name:'连接', exact:true}).click();
    await authSync.locator('#live-clock').waitFor();
    await guest.bringToFront();
    releaseRedeem();
    await guest.locator('#redeem-result').waitFor();
    await guest.unroute(privateBase + mount + '/api/invites/redeem');
    await authSync.close();
    assert(await guest.locator('#redeem-verifier-scope').isHidden());
    const bearer = await guest.locator('#redeem-token').textContent();
    assert(bearer.startsWith('pm_'));
    assert.equal(await guest.locator('#invite-role').inputValue(), 'prover+verifier');
    assert(await guest.locator('#invite-own').isChecked());
    assert.equal(await guest.locator('#worker-credential').inputValue(), 'invite');
    assert((await guest.locator('#join-command').textContent()).includes('${PROOFMESH_INVITE_TOKEN:?'));
    assert.equal(await guest.locator('#invite-url').inputValue(), privateBase + mount);
    assert.equal(await guest.locator('#invite-member').inputValue(), 'browser-member');
    await guest.locator('#invite-model').fill('deepseek-v4.1-flash');
    const proverPrompt = await guest.locator('#agent-prompt').textContent();
    assert(proverPrompt.includes('browser-member'));
    assert(proverPrompt.includes('list_exploration(work_id=...)') && proverPrompt.includes('orders[0].direction'));
    assert((await guest.locator('#redeem-shell').textContent()).includes('export PROOFMESH_INVITE_TOKEN='));
    assert((await guest.locator('#redeem-powershell').textContent()).includes(bearer));
    await guest.locator('#invite-url').fill(privateBase + '/another-team');
    assert((await guest.locator('#invite-error').textContent()).includes(privateBase + mount));
    assert.equal(await guest.locator('#join-command').textContent(), '');
    await guest.locator('#invite-url').fill(privateBase + mount);
    const health = () => guest.evaluate(async secret => (await fetch('/team/api/health',
      {headers:{Authorization:'Bearer ' + secret}})).status, bearer);
    assert.equal(await health(), 200);
    // The member saved the one-time credential above and may now leave the redemption page.
    guest.once('dialog', dialog => dialog.accept());
    await guest.getByRole('link', {name:'任务工作台', exact:true}).click();
    await guest.locator('#token').fill(bearer);
    await guest.getByRole('button', {name:'连接', exact:true}).click();
    await guest.locator('#workspace').waitFor();
    await guest.goto(privateBase + mount + '/live' + new URL(guest.url()).hash);
    await guest.locator('#workspace').waitFor();
    assert.equal(await guest.locator('#note-kind').inputValue(), 'mathlib_tip');
    assert.equal(await guest.locator('#note-kind option[value="planner_broadcast"]').count(), 0);
    await page.getByRole('link', {name:'成员接入'}).click();
    const row = panel.locator('#admin-tokens tr').filter({hasText:'browser-member'});
    await row.getByRole('button', {name:'设为可信算力'}).click();
    await row.getByText('trusted_verifier').waitFor();
    await row.getByRole('button', {name:'取消可信'}).click();
    await row.getByText('draft_verifier').waitFor();
    await row.getByRole('button', {name:'吊销'}).click();
    await row.getByText('已吊销').waitFor();
    assert.equal(await health(), 401);
    assert.equal(await panel.locator('#invite-injection').count(), 0);
    await panel.locator('#create-role').selectOption('planner');
    const previousCode = await panel.locator('#created-code').textContent();
    await panel.getByRole('button', {name:'生成邀请码（免重启生效）'}).click();
    await page.waitForFunction(old => document.querySelector('#created-code').textContent !== old &&
      document.querySelector('#created-code').textContent, previousCode);
    await guest.goto(await panel.locator('#created-url').textContent());
    await guest.locator('#redeem-member').fill('dual-workflow');
    await guest.locator('#redeem-role-prover').uncheck();
    await guest.locator('#redeem-role-planner').check();
    await guest.locator('#redeem-role-researcher').check();
    await guest.locator('#redeem-role-verifier').check();
    const issuer = privateBase + mount;
    const foreignHost = 'https://other.example.invalid:443/proofmesh/';
    const assertCommandsBlocked = async () => {
      assert((await guest.locator('#invite-error').textContent()).includes(issuer));
      for (const id of ['join-command','windows-command','client-config','agent-prompt']) {
        assert.equal(await guest.locator('#' + id).textContent(), '');
        assert(await guest.locator('[data-copy="' + id + '"]').isDisabled());
      }
    };
    await guest.locator('#invite-url').fill(foreignHost);
    await assertCommandsBlocked();
    await guest.locator('#redeem-submit').click();
    await guest.locator('#redeem-result').waitFor();
    assert.equal(await guest.locator('#invite-role').inputValue(), 'planner+researcher+verifier');
    await assertCommandsBlocked();
    await guest.locator('#invite-url').fill(privateBase + '/another-team');
    await assertCommandsBlocked();
    await guest.locator('#worker-credential').selectOption('static');
    await assertCommandsBlocked();
    await guest.locator('#worker-credential').selectOption('invite');
    await guest.locator('#invite-url').fill(issuer + '/');
    await guest.locator('#invite-model').fill('gpt-6.2-astra');
    const dualPrompt = await guest.locator('#agent-prompt').textContent();
    assert(dualPrompt.includes('Planner 拆题与调度工作流') && dualPrompt.includes('Researcher 探索工作流'));
    assert(!dualPrompt.includes('Prover 证明工作流'));
    const fallback = dualPrompt.split('\n').find(line => line.includes('缺少 claim_next_exploration'));
    assert(fallback && fallback.includes('个人令牌调用一次 claim_next_node'));
    assert(dualPrompt.includes('model_id="gpt-6.2-astra"') && dualPrompt.includes('只派给 S/A/B 档'));
    assert(dualPrompt.includes('list_exploration(work_id=...)') && dualPrompt.includes('orders[0].direction'));
    assert((await guest.locator('#join-command').textContent()).includes('verifier-worker'));
    await copyBanner.waitFor({state:'hidden'});
    await guest.locator('#invite-client').selectOption('codex');
    const managedWorker =
      'PROOFMESH_TOKEN="$PROOFMESH_INVITE_TOKEN" proofmesh verifier-worker --no-auto-discover ' +
      "--url '" + issuer + "' --admission auto";
    assert((await guest.locator('#join-command').textContent()).includes(managedWorker));
    assert(!(await guest.locator('#join-command').textContent()).includes('@v2.12.0'));
    assert((await guest.locator('#windows-command').textContent()).startsWith('codex mcp add'));
    await guest.locator('#invite-client').selectOption('cursor');
    const posixSetup = await guest.locator('#join-command').textContent();
    const proxySetup = '{ command -v proofmesh-mcp-stdio >/dev/null 2>&1 || python3 ' + proxyInstall + '; }';
    assert(posixSetup.includes(proxySetup) && posixSetup.indexOf(proxySetup) < posixSetup.indexOf(managedWorker));
    assert(await guest.locator('#windows-command-section').isVisible());
    assert.equal(await guest.locator('#windows-command').textContent(), 'python ' + proxyInstall);
    assert((await guest.locator('#client-config').textContent()).includes('proofmesh-mcp-stdio'));
    guest.once('dialog', dialog => dialog.accept());
    await guest.getByRole('link', {name:'任务工作台', exact:true}).click();
    await guest.getByRole('link', {name:'成员接入', exact:true}).click();
    for (const id of ['redeem-token','redeem-shell','redeem-powershell'])
      assert.equal(await guest.locator('#' + id).textContent(), '');
    const assertManagedWorker = async enabled => {
      assert.equal((await guest.locator('#join-command').textContent()).includes(managedWorker), enabled);
    };
    await guest.locator('#invite-member').fill('other-member');
    await assertManagedWorker(false);
    await guest.locator('#invite-member').fill('dual-workflow');
    await assertManagedWorker(true);
    await guest.locator('#worker-credential').selectOption('static');
    await assertManagedWorker(false);
    await guest.locator('#invite-url').fill(foreignHost);
    await assertCommandsBlocked();
    await guest.reload();
    assert.equal(await guest.locator('#redeem-token').textContent(), '');
    assert.equal(await guest.locator('#redeem-code').inputValue(), '');
    await page.getByRole('button', {name:'清除令牌'}).click();
    assert.equal(await page.locator('#created-code').textContent(), '');
    assert.equal(await page.locator('#agent-list').textContent(), '');
    assert(await page.locator('#provided-agents').isHidden());
    assert(await page.locator('#agent-count').isDisabled());
    assert(await panel.isHidden());
    assert.equal(await page.locator('#nodes').textContent(), '');
    assert.equal(await page.locator('#proof').textContent(), '');
    await page.reload();
    assert.equal(await page.locator('#token').inputValue(), '');
    assert(await page.locator('#admin-invites-panel').isHidden());
    assert.deepEqual(errors, []);
  } finally {
    await browser.close();
  }
}
check().catch(error => { console.error(error.stack); process.exitCode = 1; });
