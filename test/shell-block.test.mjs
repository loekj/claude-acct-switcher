// The shell block (shell_block in vdm): each Claude Code start uses the vdm proxy only when vdm
// answers, waits while vdm starts or restarts, starts at once when vdm was quit on purpose, and
// never starts a second vdm. A fake `launchctl` plays the daemon's state; a fake `claude` prints
// what it got; a fake vdm counts its starts. No real launchd, no keychain, only free ports.
import { describe, it, before, after, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync, existsSync, chmodSync } from 'node:fs';
import { execFile, execFileSync, spawn } from 'node:child_process';
import { join } from 'node:path';
import net from 'node:net';
import os from 'node:os';

const VDM = new URL('../vdm', import.meta.url).pathname;
const LABEL = 'io.github.loekj.vdm.shelltest';
const SHELLS = ['/bin/zsh', '/bin/bash'].filter(existsSync);

// A fake vdm: notes each start, listens on both ports after FAKE_DELAY_MS, quits by itself after 25 s
const FAKE_VDM = `
import net from 'node:net'; import fs from 'node:fs';
fs.appendFileSync(process.env.HOME + '/starts', 'x\\n');
const listen = () => { for (const p of [process.env.FAKE_DASH, process.env.FAKE_PROXY]) net.createServer(s => s.end()).listen(+p, '127.0.0.1'); };
setTimeout(listen, +(process.env.FAKE_DELAY_MS || 0));
setTimeout(() => process.exit(0), 25000);
`;

// launchctl print texts, as recorded from launchd
const RUNNING = '\tstate = running\n\tlast exit code = (never exited)\n';
const QUIT = '\tstate = not running\n\tlast exit code = 0\n';
const RESTARTING = [ // vdm exits 0 on SIGTERM, so a restart also shows "last exit code = 0" for a while
  '\tstate = spawn scheduled\n\tlast exit code = 0\n',
  '\tstate = SIGTERMed\n\tlast exit code = 0\n',
  '\tstate = xpcproxy\n\tlast exit code = 0\n',
  '\tstate = spawn scheduled\n\tlast exit code = 1\n', // a crash
];

const freePort = () => new Promise(res => { const s = net.createServer().listen(0, '127.0.0.1', () => { const p = s.address().port; s.close(() => res(p)); }); });
const listening = (port) => new Promise(res => { const c = net.connect(port, '127.0.0.1'); c.on('connect', () => { c.destroy(); res(true); }); c.on('error', () => res(false)); });
const sleep = (ms) => new Promise(r => setTimeout(r, ms));

describe('shell block: the proxy follows vdm at each Claude start', { skip: SHELLS.length ? false : 'no zsh or bash' }, () => {
  let root, home, bin, dash, proxy, env, lctl, plist, fake;
  const kids = [];

  before(async () => {
    root = mkdtempSync(join(os.tmpdir(), 'vdm-shell-'));
    home = join(root, 'home');
    bin = join(root, 'bin');
    mkdirSync(join(home, '.claude', 'account-switcher'), { recursive: true });
    mkdirSync(join(home, 'Library', 'LaunchAgents'), { recursive: true });
    mkdirSync(bin);
    fake = join(home, '.claude', 'account-switcher', 'dashboard.mjs');
    writeFileSync(fake, FAKE_VDM);
    writeFileSync(join(bin, 'claude'), '#!/bin/sh\necho "CLAUDE base=${ANTHROPIC_BASE_URL:-unset} args=$*"\n');
    // launchctl print: the text in $LCTL_OUT, or "not loaded" (exit 1) when that file is missing
    lctl = join(root, 'launchctl.out');
    writeFileSync(join(bin, 'launchctl'), '#!/bin/sh\n[ -f "$LCTL_OUT" ] || exit 1\ncat "$LCTL_OUT"\n');
    chmodSync(join(bin, 'claude'), 0o755);
    chmodSync(join(bin, 'launchctl'), 0o755);
    plist = join(home, 'Library', 'LaunchAgents', `${LABEL}.plist`);
    dash = await freePort();
    proxy = await freePort();
    env = { PATH: `${bin}:${process.env.PATH}`, HOME: home, LCTL_OUT: lctl, FAKE_DASH: String(dash), FAKE_PROXY: String(proxy) };
    // The block as vdm writes it (rendered without running vdm, which would read the keychain)
    const block = execFileSync('/bin/bash', ['-c', `eval "$(sed -n '/^shell_block()/,/^SHELL_EOF/p' "$VDM"; echo '}')"; shell_block`],
      { env: { PATH: process.env.PATH, VDM, DASHBOARD_PORT: String(dash), PROXY_PORT: String(proxy), LAUNCH_LABEL: LABEL }, encoding: 'utf8' });
    assert.match(block, /^# BEGIN claude-account-switcher\n[\s\S]*# END claude-account-switcher\n$/);
    writeFileSync(join(home, '.zshrc'), `alias csk="claude --skip"\n${block}`);
  });

  after(() => rmSync(root, { recursive: true, force: true }));

  // Stop every fake vdm (also ones the block started with nohup)
  afterEach(async () => {
    for (const k of kids.splice(0)) try { k.kill(); } catch {}
    try { execFileSync('pkill', ['-f', fake]); } catch {}
    for (let i = 0; i < 30 && ((await listening(dash)) || (await listening(proxy))); i++) await sleep(100);
    for (const f of [lctl, plist, join(home, 'starts')]) rmSync(f, { force: true });
  });

  const daemon = (state) => { // 'none' | 'unloaded' | launchctl print text
    if (state === 'none') return;
    writeFileSync(plist, '<plist/>');
    if (state !== 'unloaded') writeFileSync(lctl, state);
  };
  const startVdm = async (delayMs = 0) => {
    kids.push(spawn(process.execPath, [fake], { env: { ...env, FAKE_DELAY_MS: String(delayMs) }, stdio: 'ignore' }));
    if (!delayMs) while (!(await listening(proxy))) await sleep(50);
  };
  const starts = () => existsSync(join(home, 'starts')) ? readFileSync(join(home, 'starts'), 'utf8').split('\n').filter(Boolean).length : 0;
  // Run `script` in a new shell that read the block (as a new terminal does). Returns { out, ms }.
  const run = (sh, script, extraEnv = {}, { rc = true } = {}) => new Promise((res) => {
    const t0 = Date.now();
    const pre = (sh.endsWith('bash') ? 'shopt -s expand_aliases\n' : '') + (rc ? 'source "$HOME/.zshrc"\n' : '');
    execFile(sh, ['-c', pre + script], { env: { ...env, ...extraEnv }, encoding: 'utf8', timeout: 40000 },
      (_err, stdout, stderr) => res({ out: stdout + stderr, ms: Date.now() - t0 }));
  });
  const OURS = () => `base=http://localhost:${proxy}`;

  for (const sh of SHELLS) {
    const name = sh.split('/').pop();

    it(`${name}: vdm answers → Claude and the new terminal use the proxy, at once`, async () => {
      daemon(RUNNING); await startVdm();
      const { out, ms } = await run(sh, 'echo START=$ANTHROPIC_BASE_URL; claude x');
      assert.match(out, new RegExp(`START=http://localhost:${proxy}`));
      assert.match(out, new RegExp(`${OURS()} args=x`));
      assert.ok(ms < 3000, `no wait (${ms} ms)`);
    });

    it(`${name}: the terminal opened while vdm restarted; a later Claude start still gets the proxy`, async () => {
      daemon(RUNNING); await startVdm(1500);
      const { out } = await run(sh, 'echo START=${ANTHROPIC_BASE_URL:-none}; sleep 2.5; claude late');
      assert.match(out, /START=none/);
      assert.match(out, new RegExp(`${OURS()} args=late`));
    });

    for (const state of RESTARTING) {
      it(`${name}: launchd "${state.trim().replace(/\s+/g, ' ')}" → Claude waits for vdm`, async () => {
        daemon(state); await startVdm(1500);
        const { out, ms } = await run(sh, 'claude w');
        assert.match(out, new RegExp(`${OURS()} args=w`));
        assert.match(out, /Waiting for vdm to start/);
        assert.ok(ms >= 1000, `waited (${ms} ms)`);
        assert.equal(starts(), 1, 'started no second vdm');
      });
    }

    it(`${name}: vdm quit on purpose → Claude starts at once, without the proxy, and says so`, async () => {
      daemon(QUIT);
      const { out, ms } = await run(sh, `export ANTHROPIC_BASE_URL=http://localhost:${proxy}; claude q`);
      assert.match(out, /base=unset args=q/);
      assert.match(out, /vdm is off/);
      assert.ok(ms < 3000, `no long wait (${ms} ms)`);
      assert.equal(starts(), 0, 'did not start vdm');
    });

    it(`${name}: no daemon → the new terminal starts vdm once; a quick Claude start waits for that one`, async () => {
      daemon('none');
      const { out } = await run(sh, 'echo START=${ANTHROPIC_BASE_URL:-none}; claude n', { FAKE_DELAY_MS: '4000' });
      assert.match(out, /START=none/);           // the terminal waited 3 s, vdm needs 4 s
      assert.match(out, new RegExp(`${OURS()} args=n`));
      assert.equal(starts(), 1, 'one vdm');
    });

    it(`${name}: daemon not loaded (a restart) → no vdm of its own while launchd brings it back`, async () => {
      daemon('unloaded'); await startVdm(2000);  // the daemon's vdm
      const { out } = await run(sh, 'echo START=${ANTHROPIC_BASE_URL:-none}; claude u');
      assert.match(out, /START=none/);
      assert.match(out, new RegExp(`${OURS()} args=u`));
      assert.equal(starts(), 1, 'only the daemon\'s vdm');
    });

    it(`${name}: daemon not loaded for good (SSH, no GUI) → Claude starts vdm after 8 s`, async () => {
      daemon('unloaded');
      const { out, ms } = await run(sh, 'claude s');
      assert.match(out, new RegExp(`${OURS()} args=s`));
      assert.ok(ms >= 7500, `waited for a restart first (${ms} ms)`);
      assert.equal(starts(), 1);
    });

    it(`${name}: another ANTHROPIC_BASE_URL is left alone (no wait)`, async () => {
      daemon(RUNNING);
      const { out, ms } = await run(sh, 'export ANTHROPIC_BASE_URL=http://other:1; claude o');
      assert.match(out, /base=http:\/\/other:1 args=o/);
      assert.ok(ms < 3000, `no wait (${ms} ms)`);
    });

    it(`${name}: Claude Code's Bash tool keeps only the claude function; nested claude still works`, async () => {
      // Its shell snapshot drops functions whose names start with "_": the function must stand alone
      const fn = (await run(sh, 'typeset -f claude')).out;
      assert.match(fn, /account-switcher/);
      daemon(RUNNING); await startVdm();
      const up = await run(sh, `${fn}\nunset ANTHROPIC_BASE_URL; claude nested`, {}, { rc: false });
      assert.match(up.out, new RegExp(`${OURS()} args=nested`));
      assert.doesNotMatch(up.out, /not found/);
    });

    it(`${name}: an alias runs the check; your own claude function is kept; sourcing twice is fine`, async () => {
      daemon(RUNNING); await startVdm();
      // eval: zsh -c reads the whole script before the alias exists
      assert.match((await run(sh, "eval 'csk a'")).out, new RegExp(`${OURS()} args=--skip a`));
      const own = await run(sh, 'claude() { echo MINE; }; source "$HOME/.zshrc"; claude', {}, { rc: false });
      assert.equal(own.out.trim(), 'MINE');
      assert.match((await run(sh, 'source "$HOME/.zshrc"; claude t')).out, new RegExp(`${OURS()} args=t`));
    });
  }
});
