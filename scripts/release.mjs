#!/usr/bin/env node
// Publish flow that cannot rebuild-race (see build-all.mjs for the race), to
// BOTH registries from the same build:
//   1. Build every package to dist once, in topological order
//      (skipped with RELEASE_SKIP_BUILD=1 when dist comes from a prior job).
//   2. `changeset publish` once per registry, with ignore-scripts, so each
//      `npm publish` ships that dist as-is.
//   3. registry-parity.mjs: every local version must be on both registries,
//      with the same tarball integrity.
//
// One `@dekimuhq` scope lives on two registries: npmjs (public) and GitHub
// Packages (a mirror for consumers that read the scope there). No package.json
// pins a publishConfig.registry; each leg picks its registry through
// `npm_config_@dekimuhq:registry`, which changesets reads for both its
// `npm info` existence check and the `npm publish` itself.
//
// npmjs goes first: it is the public, canonical registry, and the GitHub leg's
// credential is cheap to prove beforehand (release.yml runs `npm whoami`).
//
// Re-running after a partial failure resumes: changeset skips versions a
// registry already lists. One window it cannot cover: right after a publish,
// while npmjs is still promoting a staged version, changesets' `npm info` can
// miss it and npm then refuses the re-publish ("cannot publish over"). Wait a
// few minutes and re-run.
//
// With a token in NODE_AUTH_TOKEN (release.yml fills it from
// NPM_BOOTSTRAP_TOKEN, a stage-only token) the npmjs leg STAGES instead of
// publishing: nothing is installable until a maintainer approves it with 2FA.
// changesets can only `npm publish`, which such a token is refused, so that leg
// calls `npm stage publish` itself, and the GitHub leg waits for the approval. No token → changesets + trusted publishing.
//
// When both legs run, a version goes to GitHub Packages only if this checkout
// packs to the same tarball npmjs serves: a later commit without a version bump
// would otherwise mirror bytes nobody approved. After rejecting a stage, bump or
// revert the version before the next release.
//
//   RELEASE_REGISTRIES=npmjs,github (default) | npmjs | github
//   Extra args go to `changeset publish` on the npmjs leg (e.g. --no-git-tag).
//   The github leg never creates git tags — the npmjs leg owns them.
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { REGISTRIES, publishablePackages, npmView } from './registry-parity.mjs';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
// Run changesets with node directly, never through `npx`: npm exec drops the
// scoped `npm_config_@dekimuhq:registry` (and `npm_config_provenance`) from the
// child's env, so every leg silently fell back to the repo .npmrc → npmjs
// (release run 39693683382: the github leg PUT to registry.npmjs.org).
const CHANGESET_BIN = path.join(root, 'node_modules/@changesets/cli/bin.js');
const legs = (process.env.RELEASE_REGISTRIES || 'npmjs,github').split(',').map((s) => s.trim());
for (const leg of legs) if (!REGISTRIES[leg]) throw new Error(`unknown registry leg "${leg}"`);

if (process.env.RELEASE_SKIP_BUILD !== '1')
  execFileSync(process.execPath, [path.join(root, 'scripts/build-all.mjs')], { cwd: root, stdio: 'inherit' });

// setup-node exports this placeholder when no token is supplied.
const token = process.env.NODE_AUTH_TOKEN;
const staging = Boolean(token) && token !== 'XXXXX-XXXXX-XXXXX-XXXXX';

// Versions npmjs actually serves. A staged new package shows only a placeholder,
// and a staged version of an existing package does not show at all.
async function isLive(name, version) {
  const r = await npmView(name, ['versions'], REGISTRIES.npmjs);
  if (r.error) throw new Error(`npmjs unreadable — ${name}: ${r.error}`);
  return !r.missing && [].concat(r.data.versions ?? r.data).includes(version);
}

// Dependencies first, so approving in the printed order never leaves an
// installable package pointing at a version that is still staged.
function dependencyOrder(pkgs) {
  const byName = new Map(pkgs.map((p) => [p.name, p]));
  const seen = new Set();
  const out = [];
  const visit = (p) => {
    if (seen.has(p.name)) return;
    seen.add(p.name);
    const pj = JSON.parse(fs.readFileSync(path.resolve(root, p.dir, 'package.json'), 'utf8'));
    for (const dep of Object.keys({ ...pj.dependencies, ...pj.peerDependencies })) if (byName.has(dep)) visit(byName.get(dep));
    out.push(p);
  };
  pkgs.forEach(visit);
  return out;
}

// Stage what npmjs does not serve yet, then wait for the approval. The GitHub
// Packages leg must not run first: it would ship bytes nobody has approved.
async function stageAndWait(env) {
  const pending = [];
  for (const p of dependencyOrder(publishablePackages())) if (!(await isLive(p.name, p.version))) pending.push(p);
  if (!pending.length) return;
  const failed = [];
  for (const { name, version, dir } of pending) {
    console.log(`staging ${name}@${version}`);
    try {
      execFileSync('npm', ['stage', 'publish', `./${dir}`, '--access', 'public'], { cwd: root, stdio: 'inherit', env });
    } catch {
      // Staged by an earlier run, or refused (token); the wait below decides.
      failed.push(`${name}@${version}`);
    }
  }
  if (failed.length) console.log(`::warning::not staged by this run: ${failed.join(', ')}. Read npm's error above; unless it says the version is already staged, there is nothing to approve.`);
  console.log(`\nApprove now, in this order (npmjs.com → Staged Packages, or \`npm stage approve <id>\`):`);
  for (const { name, version } of pending) console.log(`  ${name}@${version}`);

  const deadline = Date.now() + Number(process.env.RELEASE_APPROVAL_WAIT ?? 900) * 1000;
  let unreadable = false;
  for (let left = pending; ; ) {
    const still = [];
    // A failed read must not end the wait: approvals made later would not be mirrored.
    // Past the deadline, stop reading an npmjs that is failing: each failed read
    // takes about a minute and the job would time out without the message below.
    for (const p of left) {
      const skip = unreadable && Date.now() >= deadline;
      const live = !skip && (await isLive(p.name, p.version).catch((e) => {
        unreadable = true;
        console.log(`::warning::${e.message}`);
        return false;
      }));
      if (!live) still.push(p);
    }
    if (!still.length) return;
    if (Date.now() >= deadline)
      throw new Error(
        `not approved in time: ${still.map((p) => `${p.name}@${p.version}`).join(', ')}. ` +
          'GitHub Packages was not touched. Approve them, then re-run.',
      );
    left = still;
    await new Promise((r) => setTimeout(r, 30_000));
  }
}

// Every version the GitHub leg is about to publish must be, byte for byte, the
// one npmjs serves.
async function assertSameBytes() {
  const deadline = Date.now() + Number(process.env.RELEASE_APPROVAL_WAIT ?? 900) * 1000;
  const differ = [];
  for (const { name, version, dir } of publishablePackages()) {
    const mirror = await npmView(name, ['versions'], REGISTRIES.github);
    if (mirror.error) throw new Error(`GitHub Packages unreadable — ${name}: ${mirror.error}`);
    if (!mirror.missing && [].concat(mirror.data.versions ?? mirror.data).includes(version)) continue;

    const packed = JSON.parse(
      execFileSync('npm', ['pack', `./${dir}`, '--dry-run', '--json', '--ignore-scripts'], { cwd: root, encoding: 'utf8' }),
    );
    const local = Object.values(packed)[0]?.integrity;
    // A direct publish can take a few minutes to show on npmjs.
    let dist;
    for (;;) {
      dist = await npmView(`${name}@${version}`, ['dist.integrity'], REGISTRIES.npmjs);
      if (typeof dist.data === 'string' || Date.now() >= deadline) break;
      await new Promise((r) => setTimeout(r, 30_000));
    }
    const served = typeof dist.data === 'string' ? dist.data : 'not readable';
    if (!local || local !== served) differ.push(`${name}@${version} (local ${local}, npmjs ${served})`);
    if (dist.error && Date.now() >= deadline) break;
  }
  if (differ.length)
    throw new Error(
      `not what npmjs serves, GitHub Packages was not touched: ${differ.join('; ')}. ` +
        'Re-run the release run that built the npmjs version, or bump the version.',
    );
}

for (const leg of legs) {
  if (leg === 'github' && legs.includes('npmjs')) await assertSameBytes();
  const args = [CHANGESET_BIN, 'publish', ...(leg === 'npmjs' ? process.argv.slice(2) : ['--no-git-tag'])];
  console.log(`\n== publish → ${leg} (${REGISTRIES[leg]})`);
  const env = { ...process.env, npm_config_ignore_scripts: 'true', 'npm_config_@dekimuhq:registry': REGISTRIES[leg] };
  // Provenance needs a CI id-token, and GitHub Packages does not accept it.
  if (leg === 'npmjs' && process.env.GITHUB_ACTIONS === 'true') env.npm_config_provenance = 'true';
  if (leg === 'npmjs' && staging) await stageAndWait(env);
  else execFileSync(process.execPath, args, { cwd: root, stdio: 'inherit', env });
}

if (legs.length === Object.keys(REGISTRIES).length) {
  execFileSync(process.execPath, [path.join(root, 'scripts/registry-parity.mjs'), '--wait=900'], {
    cwd: root,
    stdio: 'inherit',
  });
} else {
  console.log(`\nregistry parity NOT checked: only ${legs.join(',')} ran — re-run with both legs (the default): it skips what is already published and checks the bytes first`);
}
