// The shell block (vdm _setup-shell): each Claude Code start uses the vdm proxy only when vdm
// answers, waits while vdm starts, and starts at once when vdm was quit on purpose. A fake
// `launchctl` plays the daemon's state; a fake `claude` prints what it got. No real launchd.
import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, existsSync, chmodSync } from 'node:fs';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { join } from 'node:path';
import net from 'node:net';
import os from 'node:os';

const REPO = new URL('..', import.meta.url).pathname;
const LABEL = 'io.github.loekj.vdm.shelltest';
const SHELLS = ['/bin/zsh', '/bin/bash'].filter(existsSync);

// A fake vdm: listens on both ports after FAKE_DELAY_MS, and quits by itself after 20 s
const FAKE_VDM = `
import net from 'node:net';
const listen = () => { for (const p of [process.env.FAKE_DASH, process.env.FAKE_PROXY]) net.createServer(s => s.end()).listen(+p, '127.0.0.1'); };
setTimeout(listen, +(process.env.FAKE_DELAY_MS || 0));
setTimeout(() => process.exit(0), 20000);
`;

const freePort = () => new Promise(res => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const listening = (port) => new Promise(res => { const c = net.connect(port, '127.0.0.1'); c.on('connect', () => { c.destroy(); res(true); }); c.on('error', () => res(false)); });

describe('shell block: the proxy follows vdm at each Claude start', { skip: SHELLS.length ? false : 'no zsh or bash' }, () => {
  let root, home, bin, dash, proxy, env, lctl, plist;
  const kids = [];

  before(async () => {
    root = mkdtempSync(join(os.tmpdir(), 'vdm-shell-'));
    home = join(root, 'home');
    bin = join(root, 'bin');
    mkdirSync(join(home, '.claude', 'account-switcher'), { recursive: true });
    mkdirSync(join(home, 'Library', 'LaunchAgents'), { recursive: true });
    mkdirSync(bin);
    writeFileSync(join(home, '.claude', 'account-switcher', 'dashboard.mjs'), FAKE_VDM);
    writeFileSync(join(bin, 'claude'), '#!/bin/sh\necho "CLAUDE base=${ANTHROPIC_BASE_URL:-unset} args=$*"\n');
    // launchctl print: the text in $LCTL_OUT, or "not loaded" (exit 1) when that file is missing
    lctl = join(root, 'launchctl.out');
    writeFileSync(join(bin, 'launchctl'), '#!/bin/sh\n[ -f "$LCTL_OUT" ] || exit 1\ncat "$LCTL_OUT"\n');
    chmodSync(join(bin, 'claude'), 0o755);
    chmodSync(join(bin, 'launchctl'), 0o755);
    plist = join(home, 'Library', 'LaunchAgents', `${LABEL}.plist`);
    dash = await freePort();
    proxy = await freePort();
    env = {
      PATH: `${bin}:${process.env.PATH}`, HOME: home, LCTL_OUT: lctl,
      FAKE_DASH: String(dash), FAKE_PROXY: String(proxy),
      CSW_PORT: String(dash), CSW_PROXY_PORT: String(proxy), VDM_LAUNCH_LABEL: LABEL,
    };
    // The real installer step writes the block
    writeFileSync(join(home, '.zshrc'), 'alias csk="claude --skip"\n');
    execFileSync(join(REPO, 'vdm'), ['_setup-shell'], { env, encoding: 'utf8' });
  });

  after(() => rmSync(root, { recursive: true, force: true }));

  // Stop every fake vdm (also ones the block started with nohup)
  afterEach(async () => {
    for (const k of kids.splice(0)) try { k.kill(); } catch {}
    try { execFileSync('/bin/sh', ['-c', `lsof -tiTCP:${dash} -iTCP:${proxy} -sTCP:LISTEN | xargs kill 2>/dev/null; true`]); } catch {}
    for (let i = 0; i < 20 && ((await listening(dash)) || (await listening(proxy))); i++) await new Promise(r => setTimeout(r, 100));
    rmSync(lctl, { force: true });
    rmSync(plist, { force: true });
  });

  const daemon = (state) => { // 'none' | 'unloaded' | launchctl print text
    if (state === 'none') return;
    writeFileSync(plist, '<plist/>');
    if (state !== 'unloaded') writeFileSync(lctl, state);
  };
  const startVdm = (delayMs = 0) => {
    const k = spawn(process.execPath, [join(home, '.claude', 'account-switcher', 'dashboard.mjs')], { env: { ...env, FAKE_DELAY_MS: String(delayMs) }, stdio: 'ignore' });
    kids.push(k);
    return delayMs ? null : new Promise(async r => { while (!(await listening(proxy))) await new Promise(t => setTimeout(t, 50)); r(); });
  };
  // Run `script` in a new interactive-like shell that read the block. Returns { out, ms }.
  const run = (sh, script, extraEnv = {}) => new Promise((res) => {
    const t0 = Date.now();
    const pre = sh.endsWith('bash') ? 'shopt -s expand_aliases; ' : '';
    execFile(sh, ['-c', `${pre}source "$HOME/.zshrc"\n${script}`], { env: { ...env, ...extraEnv }, encoding: 'utf8', timeout: 30000 },
      (_err, stdout, stderr) => res({ out: stdout + stderr, ms: Date.now() - t0 }));
  });
  const OURS = () => `base=http://localhost:${proxy}`;

  for (const sh of SHELLS) {
    const name = sh.split('/').pop();

    it(`${name}: vdm answers → Claude and the new terminal use the proxy`, async () => {
      daemon('\tstate = running\n'); await startVdm();
      const { out, ms } = await run(sh, 'echo START=$ANTHROPIC_BASE_URL; claude x');
      assert.match(out, new RegExp(`START=http://localhost:${proxy}`));
      assert.match(out, new RegExp(`${OURS()} args=x`));
      assert.ok(ms < 3000, `no wait (${ms} ms)`);
    });

    it(`${name}: the terminal opened while vdm restarted; a later Claude start still gets the proxy`, async () => {
      daemon('\tstate = running\n'); startVdm(1500);
      const { out } = await run(sh, 'echo START=${ANTHROPIC_BASE_URL:-none}; sleep 2.5; claude late');
      assert.match(out, /START=none/);
      assert.match(out, new RegExp(`${OURS()} args=late`));
    });

    it(`${name}: vdm is starting (or crashed: launchd restarts it) → Claude waits for it`, async () => {
      daemon('\tstate = spawn scheduled\n\tlast exit code = 1\n'); startVdm(2000);
      const { out, ms } = await run(sh, 'claude w');
      assert.match(out, new RegExp(`${OURS()} args=w`));
      assert.match(out, /Waiting for vdm to start/);
      assert.ok(ms >= 1500, `waited (${ms} ms)`);
    });

    it(`${name}: vdm quit on purpose → Claude starts at once, without the proxy, and says so`, async () => {
      daemon('\tstate = not running\n\tlast exit code = 0\n');
      const { out, ms } = await run(sh, `export ANTHROPIC_BASE_URL=http://localhost:${proxy}; claude q`);
      assert.match(out, /base=unset args=q/);
      assert.match(out, /vdm is off/);
      assert.ok(ms < 3000, `no wait (${ms} ms)`);
      assert.equal(await listening(proxy), false, 'did not start vdm');
    });

    it(`${name}: no daemon → Claude starts vdm and waits for it`, async () => {
      daemon('none');
      const { out } = await run(sh, 'claude n', { FAKE_DELAY_MS: '1000' });
      assert.match(out, new RegExp(`${OURS()} args=n`));
    });

    it(`${name}: another ANTHROPIC_BASE_URL is left alone (no wait)`, async () => {
      daemon('\tstate = running\n');
      const { out, ms } = await run(sh, 'export ANTHROPIC_BASE_URL=http://other:1; claude o');
      assert.match(out, /base=http:\/\/other:1 args=o/);
      assert.ok(ms < 3000, `no wait (${ms} ms)`);
    });

    it(`${name}: an alias runs the check; your own claude function is kept; sourcing twice is fine`, async () => {
      daemon('\tstate = running\n'); await startVdm();
      // eval: zsh -c reads the whole script before the alias exists
      assert.match((await run(sh, "eval 'csk a'")).out, new RegExp(`${OURS()} args=--skip a`));
      const own = await new Promise(res => execFile(sh, ['-c', 'claude() { echo MINE; }; source "$HOME/.zshrc"; claude'], { env, encoding: 'utf8' }, (_err, o) => res(o)));
      assert.equal(own.trim(), 'MINE');
      assert.match((await run(sh, 'source "$HOME/.zshrc"; claude t')).out, new RegExp(`${OURS()} args=t`));
    });
  }
});
