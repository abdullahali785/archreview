// Who gets a review (M8). Trusted authors are reviewed automatically; anyone else needs a
// maintainer to add the review label. It runs inside the action, so a company can't break
// it by miscopying an `if:` line. Output: run=true|false, a one-line reason, and (M8)
// remove_label=true when REVIEW_LABEL_MODE is 'once' (default) and the label started this run
// (or, for an outside PR, is the only reason it runs): one label = one review; re-add it for the next one.
// v1.2: runs on pull_request. A PR from a fork gets no secrets there, so the main workflow only marks it
// (fork=true) and the optional archreview-forks.yml reviews it; that file calls decide() with forkStage.
const ASSOCIATIONS = new Set(['OWNER', 'MEMBER', 'COLLABORATOR', 'CONTRIBUTOR',
  'FIRST_TIME_CONTRIBUTOR', 'FIRST_TIMER', 'NONE']);
const EVENTS = new Set(['opened', 'synchronize', 'reopened', 'labeled']);

function parseTrusted(csv) {
  const ok = [], bad = [];
  for (const raw of String(csv || '').split(',')) {
    const a = raw.trim().toUpperCase();
    if (!a) continue;
    (ASSOCIATIONS.has(a) ? ok : bad).push(a);
  }
  return { trusted: new Set(ok), bad };
}

// A PR whose branch lives in another repository (or in a deleted fork) is a fork PR.
function isFork(pr) {
  const head = pr.head?.repo?.full_name, base = pr.base?.repo?.full_name;
  return !head || !base || head.toLowerCase() !== base.toLowerCase();
}

function decide({ eventName, payload, trustedCsv, label, labelMode, forkStage = false }) {
  const { trusted, bad } = parseTrusted(trustedCsv);
  const warnings = bad.length ? [`trusted-authors: ignored unknown value(s) ${bad.join(', ').slice(0, 80)}`] : [];
  let mode = String(labelMode || 'once').trim().toLowerCase();
  if (!['once', 'keep'].includes(mode)) {
    warnings.push("review-label-mode must be 'once' or 'keep'; used once");
    mode = 'once';
  }
  const pr = payload.pull_request;
  if (eventName !== 'pull_request' || !pr) {
    return { run: false, reason: `not a pull_request event (${eventName})`, warnings };
  }
  if (!EVENTS.has(payload.action)) {
    return { run: false, reason: `PR event '${payload.action}' doesn't need a review`, warnings };
  }
  if (payload.action === 'labeled' && payload.label?.name !== label) {
    return { run: false, reason: 'a different label was added', warnings };
  }
  if ((pr.user?.login || '').toLowerCase() === 'dependabot[bot]') {
    return { run: false, reason: "Dependabot PRs aren't reviewed: GitHub gives them no secrets and a read-only token", warnings };
  }
  if (!forkStage && isFork(pr)) {
    return { run: false, fork: true, warnings,
             reason: 'PR from a fork: GitHub gives fork PRs no secrets, so archreview-forks.yml reviews it (if installed)' };
  }
  const who = pr.author_association;
  // Adding the label is a "review now" button, for anyone: in 'once' mode it is taken off again,
  // or a repo that reviews only on `labeled` would need it removed by hand before each re-review.
  const byLabel = payload.action === 'labeled' && mode === 'once';
  if (trusted.has(who)) return { run: true, reason: `trusted author (${who})`, warnings, removeLabel: byLabel };
  if ((pr.labels || []).some(l => l.name === label)) {
    return { run: true, reason: `the '${label}' label is on the PR`, warnings, removeLabel: mode === 'once' };
  }
  return { run: false, reason: `author is ${who}: a maintainer can add the '${label}' label to review it`, warnings };
}

module.exports = async ({ context, core }) => {
  const d = decide({ eventName: context.eventName, payload: context.payload, trustedCsv: process.env.TRUSTED_AUTHORS,
                     label: process.env.REVIEW_LABEL, labelMode: process.env.REVIEW_LABEL_MODE });
  d.warnings.forEach(w => core.warning(w));
  core.info(`Review ${d.run ? 'runs' : 'skipped'}: ${d.reason}` + (d.removeLabel ? ' (label removed afterwards)' : ''));
  core.setOutput('run', d.run ? 'true' : 'false');
  core.setOutput('remove_label', d.removeLabel ? 'true' : 'false');
  core.setOutput('fork', d.fork ? 'true' : 'false');
};
module.exports.decide = decide;
module.exports.isFork = isFork;

// After a label-triggered review in 'once' mode: take the label off. Missing label = fine.
module.exports.removeLabel = async ({ github, context, core }) => {
  const name = process.env.REVIEW_LABEL;
  try {
    await github.rest.issues.removeLabel({ ...context.repo, issue_number: context.payload.pull_request.number, name });
    core.info(`Removed the '${name}' label: add it again to review the next push.`);
  } catch (e) {
    if (e.status === 404) core.info(`The '${name}' label was already gone.`);
    else core.warning(`Could not remove the '${name}' label (${e.status ?? ''}): ${e.message}`);
  }
};
