// Fork PRs (v1.2), for the optional archreview-forks.yml. GitHub gives a fork PR's pull_request run
// no secrets and a read-only token, so the main workflow only leaves a marker artifact (gate.js said
// fork=true). archreview-forks.yml then runs on workflow_run, with the key, on the default branch:
// this script checks the marker, finds the PR through the API and applies the same gate rules.
// Trust: the marker only says "look"; a fork can fake it, so nothing in it is read. The PR comes
// from the API (by the fork's owner + branch) and must have the commit that ran as its latest.
const fs = require('fs');
const path = require('path');
const { decide } = require('./gate.js');

const MARKER = 'archreview-fork-pr';
const saved = () => path.join(process.env.RUNNER_TEMP || '/tmp', 'archreview-fork-pr.json');

async function findPr({ github, context }) {
  const run = context.payload.workflow_run;
  if (!run || run.event !== 'pull_request') return { skip: 'not started by a pull request run' };
  const arts = await github.rest.actions.listWorkflowRunArtifacts({ ...context.repo, run_id: run.id, per_page: 100 });
  if (!(arts.data.artifacts || []).some(a => a.name === MARKER)) {
    return { skip: 'the ArchReview run did not hand a fork PR over (not a fork PR, or not reviewable)' };
  }
  const owner = run.head_repository?.owner?.login;
  if (!owner || !run.head_branch) return { skip: 'the fork is gone' };
  const { data } = await github.rest.pulls.list({ ...context.repo, state: 'open', head: `${owner}:${run.head_branch}`, per_page: 10 });
  const pr = (data || []).find(p => p.head?.sha === run.head_sha);
  if (!pr) return { skip: 'no open PR has this commit as its latest (a newer push gets its own review)' };
  return { pr };
}

module.exports = async ({ github, context, core }) => {
  const out = (run, reason, extra = {}) => {
    core.info(`Review ${run ? 'runs' : 'skipped'}: ${reason}` + (extra.remove ? ' (label removed afterwards)' : ''));
    core.setOutput('run', run ? 'true' : 'false');
    core.setOutput('remove_label', extra.remove ? 'true' : 'false');
    core.setOutput('fork', 'false');
    if (extra.pr) {
      core.setOutput('pr_number', String(extra.pr.number));
      core.setOutput('head_sha', extra.pr.head.sha);
    }
  };
  const f = await findPr({ github, context });
  if (f.skip) return out(false, f.skip);
  const pr = f.pr;
  const main = context.payload.repository?.default_branch;
  if (main && pr.base?.ref !== main) {
    return out(false, `fork PRs are reviewed against the default branch only (this one targets ${pr.base?.ref})`);
  }
  const d = decide({ eventName: 'pull_request', payload: { action: 'synchronize', pull_request: pr }, forkStage: true,
                     trustedCsv: process.env.TRUSTED_AUTHORS, label: process.env.REVIEW_LABEL, labelMode: process.env.REVIEW_LABEL_MODE });
  d.warnings.forEach(w => core.warning(w));
  if (d.run) fs.writeFileSync(saved(), JSON.stringify(pr));
  out(d.run, `fork PR #${pr.number}: ${d.reason}`, { remove: d.removeLabel, pr: d.run ? pr : null });
};

// The other scripts read the PR from the event. A workflow_run event has none: give them the one found above.
module.exports.attach = (context) => {
  if (!context.payload.pull_request && fs.existsSync(saved())) context.payload.pull_request = JSON.parse(fs.readFileSync(saved(), 'utf8'));
  return context;
};
module.exports.findPr = findPr;
module.exports.MARKER = MARKER;
